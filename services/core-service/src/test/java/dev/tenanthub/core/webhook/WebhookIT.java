package dev.tenanthub.core.webhook;

import static dev.tenanthub.core.TestTokens.GLOBEX;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import dev.tenanthub.core.Fixtures;
import dev.tenanthub.core.IntegrationTest;
import dev.tenanthub.core.TestDns;
import dev.tenanthub.core.TestTokens;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.UUID;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.function.IntSupplier;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.TestPropertySource;

/**
 * Webhooks ponta a ponta com o despachante ligado: assinatura HMAC, retry com backoff, desativação,
 * redirect não seguido e DNS rebinding barrado na entrega (S-06, I-07, D-06).
 *
 * <p>http:// e 127.0.0.1 só passam aqui, por opt-in explícito, para alcançar o receptor de teste.
 */
@TestPropertySource(
    properties = {
      "tenanthub.webhooks.dispatch-enabled=true",
      "tenanthub.webhooks.allow-http=true",
      "tenanthub.webhooks.allowed-private-addresses=127.0.0.1",
      "tenanthub.webhooks.poll-interval=PT0.1S",
      "tenanthub.webhooks.retry-base=PT0.1S",
      "tenanthub.webhooks.max-attempts=3",
      "tenanthub.webhooks.disable-after-failed-deliveries=2",
      "tenanthub.webhooks.connect-timeout=PT0.5S",
      "tenanthub.webhooks.response-timeout=PT1S"
    })
class WebhookIT extends IntegrationTest {

  record Received(String path, Map<String, String> headers, String body) {}

  static final Queue<Received> RECEIVED = new ConcurrentLinkedQueue<>();

  /**
   * Resposta do receptor por path: cada teste tem o seu, e retries de outros testes não interferem.
   */
  static final Map<String, IntSupplier> RESPONSES = new java.util.concurrent.ConcurrentHashMap<>();

  static final int PORT = startReceiver();

  @Autowired ObjectMapper json;
  @Autowired Fixtures fixtures;
  @Autowired WebhookDeliveryRepository deliveries;
  @Autowired WebhookEndpointRepository endpoints;

  // um tenant por teste: endpoints de testes anteriores continuam ativos e receberiam os eventos
  private final UUID tenant = UUID.randomUUID();
  private final String admin = TestTokens.user(tenant, "ADMIN");
  private final String member = TestTokens.user(tenant, "MEMBER");

  /**
   * Fila vazia no início: entregas pendentes criadas por outras suítes não disputam o despachante.
   */
  @BeforeAll
  static void drainQueue() throws Exception {
    try (var su =
        java.sql.DriverManager.getConnection(
            POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword())) {
      su.createStatement()
          .executeUpdate(
              "UPDATE webhook_deliveries SET status = 'FAILED' WHERE status = 'PENDING'");
    }
  }

  private String path() {
    return "/hook/" + tenant;
  }

  private List<Received> received() {
    return RECEIVED.stream().filter(r -> r.path().startsWith(path())).toList();
  }

  private void respond(IntSupplier status) {
    RESPONSES.put(path(), status);
  }

  private static int startReceiver() {
    try {
      HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
      s.createContext(
          "/",
          ex -> {
            var headers = new java.util.TreeMap<String, String>(String.CASE_INSENSITIVE_ORDER);
            ex.getRequestHeaders().forEach((k, v) -> headers.put(k, v.getFirst()));
            RECEIVED.add(
                new Received(
                    ex.getRequestURI().getPath(),
                    headers,
                    new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
            int status = RESPONSES.getOrDefault(ex.getRequestURI().getPath(), () -> 200).getAsInt();
            if (status == 302) {
              ex.getResponseHeaders()
                  .add(
                      "Location",
                      "http://stub.example.test:"
                          + ex.getLocalAddress().getPort()
                          + "/internal-admin");
            }
            ex.sendResponseHeaders(status, -1);
            ex.close();
          });
      s.start();
      return s.getAddress().getPort();
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }

  private MockHttpServletResponse register(String token, String url, String... events)
      throws Exception {
    return mvc.perform(
            post("/api/webhooks")
                .header("Authorization", bearer(token))
                .contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("url", url, "events", List.of(events)))))
        .andReturn()
        .getResponse();
  }

  private JsonNode registered(String url) throws Exception {
    var r = register(admin, url, "task.created");
    assertThat(r.getStatus()).as(r.getContentAsString()).isEqualTo(201);
    return json.readTree(r.getContentAsString());
  }

  private void createTask(String token, UUID project) throws Exception {
    mvc.perform(
            post("/api/projects/" + project + "/tasks")
                .header("Authorization", bearer(token))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"title\":\"webhook me\"}"))
        .andReturn();
  }

  private List<WebhookDelivery> deliveriesOf(String webhookId) {
    return as(
        tenant,
        () -> deliveries.findTop50ByEndpointIdOrderByCreatedAtDesc(UUID.fromString(webhookId)));
  }

  private String url() {
    return "http://stub.example.test:" + PORT + path();
  }

  @Test
  void deliversSignedEventsThatTheReceiverCanVerify() throws Exception {
    var hook = registered(url());
    String secret = hook.get("secret").asText();
    assertThat(secret).startsWith("whsec_");
    createTask(member, fixtures.create(tenant).project());

    await().atMost(Duration.ofSeconds(5)).until(() -> !received().isEmpty());
    Received r = received().getFirst();
    String ts = r.headers().get("X-TenantHub-Timestamp");
    assertThat(Math.abs(Instant.now().getEpochSecond() - Long.parseLong(ts))).isLessThan(30);
    assertThat(r.headers().get("X-TenantHub-Signature"))
        .isEqualTo(
            "v1=" + WebhookDispatcher.sign(secret.getBytes(StandardCharsets.UTF_8), ts, r.body()));
    assertThat(r.headers().get("X-TenantHub-Event")).isEqualTo("task.created");
    var body = json.readTree(r.body());
    assertThat(body.get("type").asText()).isEqualTo("task.created");
    assertThat(body.at("/data/title").asText()).isEqualTo("webhook me");
    await()
        .untilAsserted(
            () ->
                assertThat(deliveriesOf(hook.at("/webhook/id").asText()))
                    .singleElement()
                    .satisfies(
                        d ->
                            assertThat(d.getStatus()).isEqualTo(WebhookDelivery.Status.DELIVERED)));
  }

  @Test
  void failedDeliveriesAreRetriedWithBackoff() throws Exception {
    var calls = new java.util.concurrent.atomic.AtomicInteger();
    respond(() -> calls.incrementAndGet() < 3 ? 500 : 200);
    var hook = registered(url());
    createTask(member, fixtures.create(tenant).project());

    await()
        .atMost(Duration.ofSeconds(10))
        .untilAsserted(
            () ->
                assertThat(deliveriesOf(hook.at("/webhook/id").asText()))
                    .singleElement()
                    .satisfies(
                        d -> {
                          assertThat(d.getStatus()).isEqualTo(WebhookDelivery.Status.DELIVERED);
                          assertThat(d.getAttempts()).isEqualTo(3);
                        }));
  }

  @Test
  void endpointIsDisabledAfterRepeatedlyExhaustedDeliveries() throws Exception {
    respond(() -> 500);
    var hook = registered(url());
    String id = hook.at("/webhook/id").asText();
    var project = fixtures.create(tenant).project();
    createTask(member, project);
    createTask(member, project);

    await()
        .atMost(Duration.ofSeconds(10))
        .untilAsserted(
            () ->
                assertThat(
                        as(
                            tenant,
                            () -> endpoints.findById(UUID.fromString(id)).orElseThrow().isActive()))
                    .isFalse());
    assertThat(deliveriesOf(id))
        .allSatisfy(d -> assertThat(d.getStatus()).isEqualTo(WebhookDelivery.Status.FAILED));
  }

  @Test
  void redirectsAreNeverFollowed() throws Exception {
    respond(() -> 302);
    var hook = registered(url());
    createTask(member, fixtures.create(tenant).project());

    await()
        .atMost(Duration.ofSeconds(10))
        .untilAsserted(
            () ->
                assertThat(deliveriesOf(hook.at("/webhook/id").asText()))
                    .singleElement()
                    .satisfies(d -> assertThat(d.getAttempts()).isGreaterThanOrEqualTo(1)));
    assertThat(RECEIVED).noneMatch(r -> r.path().equals("/internal-admin"));
  }

  @Test
  void dnsRebindingAfterRegistrationIsBlockedAtDelivery() throws Exception {
    TestDns.sequence("rebind.example.test", "203.0.113.11", "10.9.8.7");
    var hook = registered("http://rebind.example.test:" + PORT + path());
    createTask(member, fixtures.create(tenant).project());

    await()
        .atMost(Duration.ofSeconds(10))
        .untilAsserted(
            () ->
                assertThat(deliveriesOf(hook.at("/webhook/id").asText()))
                    .singleElement()
                    .satisfies(
                        d ->
                            assertThat(d.getLastError())
                                .startsWith("bloqueado: destino em rede interna: 10.9.8.7")));
    assertThat(received()).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "https://169.254.169.254/latest/meta-data/",
        "http://metadata.example.test/",
        "https://internal.example.test/",
        "https://10.0.0.1/hook",
        "https://[::1]/hook",
        "https://user:pw@hooks.example.test/hook",
        "ftp://hooks.example.test/hook",
        "https://unknown.example.test/hook"
      })
  void registrationRejectsInternalOrMalformedTargets(String url) throws Exception {
    var r = register(admin, url, "task.created");
    assertThat(r.getStatus()).as(url).isEqualTo(400);
  }

  @Test
  void onlyAdminsRegisterAndEventsAreLimited() throws Exception {
    assertThat(register(member, url(), "task.created").getStatus()).isEqualTo(403);
    assertThat(register(admin, url(), "user.deleted").getStatus()).isEqualTo(400);
  }

  @Test
  void otherTenantsEventsNeverReachThisEndpoint() throws Exception {
    var hook = registered(url());
    createTask(TestTokens.user(GLOBEX, "MEMBER"), fixtures.create(GLOBEX).project());
    Thread.sleep(500);
    assertThat(received()).isEmpty();
    assertThat(deliveriesOf(hook.at("/webhook/id").asText())).isEmpty();
    var list =
        mvc.perform(
                get("/api/webhooks")
                    .header("Authorization", bearer(TestTokens.user(GLOBEX, "ADMIN"))))
            .andReturn()
            .getResponse()
            .getContentAsString();
    assertThat(list).doesNotContain(hook.at("/webhook/id").asText());
  }
}
