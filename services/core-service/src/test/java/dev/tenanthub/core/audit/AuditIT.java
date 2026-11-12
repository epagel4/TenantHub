package dev.tenanthub.core.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tenanthub.core.ApiCatalog;
import dev.tenanthub.core.ApiCatalog.Endpoint;
import dev.tenanthub.core.Fixtures;
import dev.tenanthub.core.IntegrationTest;
import dev.tenanthub.core.TestTokens;
import java.sql.DriverManager;
import java.util.ArrayList;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Trilha de auditoria: completa, imutável e verificável (R-01, R-02, T-03). Cada teste usa um
 * tenant próprio.
 */
class AuditIT extends IntegrationTest {

  @Autowired Fixtures fixtures;
  @Autowired JdbcTemplate jdbc;
  @Autowired ObjectMapper json;

  private long count(UUID tenant) {
    return as(tenant, () -> jdbc.queryForObject("SELECT count(*) FROM audit_events", Long.class));
  }

  static Stream<Named<Endpoint>> auditedEndpoints() {
    return ApiCatalog.ENDPOINTS.stream()
        .filter(
            e ->
                !e.method().equals("GET")
                    || e.path().startsWith("/api/privacy")
                    || e.path().startsWith("/api/audit-events"))
        .map(e -> Named.of(e.toString(), e));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("auditedEndpoints")
  void everyWriteAndSensitiveReadIsAuditedExactlyOnce(Endpoint endpoint) throws Exception {
    UUID tenant = UUID.randomUUID();
    var data = fixtures.create(tenant);
    String subject = "user-" + UUID.randomUUID();
    var req =
        request(HttpMethod.valueOf(endpoint.method()), endpoint.uri(data.ids()))
            .header("Authorization", bearer(TestTokens.user(tenant, "OWNER", subject)))
            .header("X-Request-Id", "req-" + subject);
    if (endpoint.body() != null) {
      req.contentType(MediaType.APPLICATION_JSON).content(endpoint.body());
    }
    mvc.perform(req);

    var events =
        as(
            tenant,
            () ->
                jdbc.queryForList(
                    "SELECT actor_id, action, outcome, request_id FROM audit_events"));
    assertThat(events).hasSize(1);
    assertThat(events.getFirst())
        .containsEntry("actor_id", subject)
        .containsEntry("request_id", "req-" + subject);
    assertThat((String) events.getFirst().get("action")).startsWith(endpoint.method() + " /api/");
  }

  @Test
  void readsAreNotAudited() throws Exception {
    UUID tenant = UUID.randomUUID();
    mvc.perform(
        get("/api/projects").header("Authorization", bearer(TestTokens.user(tenant, "OWNER"))));
    assertThat(count(tenant)).isZero();
  }

  @Test
  void deniedRequestsAreAuditedWithTheReason() throws Exception {
    UUID tenant = UUID.randomUUID();
    var data = fixtures.create(tenant);
    mvc.perform(
        post("/api/projects")
            .header("Authorization", bearer(TestTokens.user(tenant, "VIEWER")))
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"name\":\"x\"}"));
    mvc.perform(
        put("/api/comments/" + data.comment())
            .header("Authorization", bearer(TestTokens.user(tenant, "MEMBER")))
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"body\":\"x\"}"));

    var events =
        as(
            tenant,
            () ->
                jdbc.queryForList(
                    "SELECT action, outcome, status, detail FROM audit_events ORDER BY id"));
    assertThat(events).hasSize(2);
    assertThat(events.get(0)).containsEntry("outcome", "DENIED").containsEntry("status", 403);
    assertThat(events.get(1))
        .containsEntry("outcome", "DENIED")
        .containsEntry("action", "PUT /api/comments/{id}");
    assertThat((String) events.get(1).get("detail")).contains("autor, < 24 h");
  }

  @Test
  void ipAndUserAgentLiveOutsideTheHashedRow() throws Exception {
    UUID tenant = UUID.randomUUID();
    mvc.perform(
        post("/api/projects")
            .header("Authorization", bearer(TestTokens.user(tenant, "OWNER")))
            .header("X-Forwarded-For", "198.51.100.7")
            .header("User-Agent", "curl/8.11")
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"name\":\"x\"}"));
    var ctx = as(tenant, () -> jdbc.queryForMap("SELECT ip, user_agent FROM audit_event_context"));
    assertThat(ctx).containsEntry("ip", "198.51.100.7").containsEntry("user_agent", "curl/8.11");
    assertThat(
            jdbc.queryForList(
                "SELECT column_name FROM information_schema.columns WHERE table_name = 'audit_events'",
                String.class))
        .doesNotContain("ip", "user_agent");
  }

  @Test
  void theApplicationCanOnlyAppend() throws Exception {
    UUID tenant = UUID.randomUUID();
    mvc.perform(
        post("/api/projects")
            .header("Authorization", bearer(TestTokens.user(tenant, "OWNER")))
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"name\":\"x\"}"));
    as(
        tenant,
        () -> {
          assertThatThrownBy(() -> jdbc.update("UPDATE audit_events SET actor_id = 'someone-else'"))
              .rootCause()
              .hasMessageContaining("permission denied");
          assertThatThrownBy(() -> jdbc.update("DELETE FROM audit_events"))
              .rootCause()
              .hasMessageContaining("permission denied");
          return null;
        });
    try (var su =
        DriverManager.getConnection(
            POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword())) {
      assertThatThrownBy(
              () -> su.createStatement().executeUpdate("UPDATE audit_events SET actor_id = 'x'"))
          .hasMessageContaining("append-only");
      assertThatThrownBy(() -> su.createStatement().executeUpdate("TRUNCATE audit_events CASCADE"))
          .hasMessageContaining("append-only");
    }
  }

  @Test
  void tamperingWithTheTrailIsDetected() throws Exception {
    UUID tenant = UUID.randomUUID();
    String owner = TestTokens.user(tenant, "OWNER");
    for (int i = 0; i < 3; i++) {
      mvc.perform(
          post("/api/projects")
              .header("Authorization", bearer(owner))
              .contentType(MediaType.APPLICATION_JSON)
              .content("{\"name\":\"p" + i + "\"}"));
    }
    assertThat(verification(owner).get("valid").asBoolean()).isTrue();
    long victim =
        as(tenant, () -> jdbc.queryForObject("SELECT min(id) + 1 FROM audit_events", Long.class));

    // um DBA com superuser desliga o trigger e reescreve o autor de um evento
    try (var su =
        DriverManager.getConnection(
            POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword())) {
      var st = su.createStatement();
      st.execute("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update");
      st.executeUpdate("UPDATE audit_events SET actor_id = 'innocent' WHERE id = " + victim);
      st.execute("ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update");
    }

    var result = verification(owner);
    assertThat(result.get("valid").asBoolean()).isFalse();
    assertThat(result.get("brokenAt").asLong()).isEqualTo(victim);
  }

  @Test
  void concurrentWritesKeepASingleValidChain() throws Exception {
    UUID tenant = UUID.randomUUID();
    String owner = TestTokens.user(tenant, "OWNER");
    var work = new ArrayList<Callable<Integer>>();
    for (int i = 0; i < 20; i++) {
      int n = i;
      work.add(
          () ->
              mvc.perform(
                      post("/api/projects")
                          .header("Authorization", bearer(owner))
                          .contentType(MediaType.APPLICATION_JSON)
                          .content("{\"name\":\"c" + n + "\"}"))
                  .andReturn()
                  .getResponse()
                  .getStatus());
    }
    try (var pool = Executors.newFixedThreadPool(6)) {
      for (var f : pool.invokeAll(work)) {
        assertThat(f.get()).isEqualTo(201);
      }
    }
    var v = verification(owner);
    assertThat(v.get("valid").asBoolean()).isTrue();
    assertThat(v.get("checked").asLong()).isEqualTo(20);
  }

  @Test
  void adminsQueryOnlyTheirTenantsTrail() throws Exception {
    UUID tenant = UUID.randomUUID();
    String subject = "actor-" + UUID.randomUUID();
    mvc.perform(
        post("/api/projects")
            .header("Authorization", bearer(TestTokens.user(tenant, "MEMBER", subject)))
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"name\":\"x\"}"));
    String body =
        mvc.perform(
                get("/api/audit-events")
                    .queryParam("actor", subject)
                    .header("Authorization", bearer(TestTokens.user(tenant, "ADMIN"))))
            .andReturn()
            .getResponse()
            .getContentAsString();
    assertThat(json.readTree(body))
        .singleElement()
        .satisfies(e -> assertThat(e.get("outcome").asText()).isEqualTo("DENIED"));
    String other =
        mvc.perform(
                get("/api/audit-events")
                    .queryParam("actor", subject)
                    .header("Authorization", bearer(TestTokens.user(UUID.randomUUID(), "ADMIN"))))
            .andReturn()
            .getResponse()
            .getContentAsString();
    assertThat(other).isEqualTo("[]");
  }

  private com.fasterxml.jackson.databind.JsonNode verification(String token) throws Exception {
    return json.readTree(
        mvc.perform(get("/api/audit-events/verification").header("Authorization", bearer(token)))
            .andReturn()
            .getResponse()
            .getContentAsString());
  }
}
