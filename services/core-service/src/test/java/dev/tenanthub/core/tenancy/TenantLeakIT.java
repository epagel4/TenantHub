package dev.tenanthub.core.tenancy;

import static dev.tenanthub.core.TestTokens.ACME;
import static dev.tenanthub.core.TestTokens.GLOBEX;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

import dev.tenanthub.core.ApiCatalog;
import dev.tenanthub.core.ApiCatalog.Endpoint;
import dev.tenanthub.core.Fixtures;
import dev.tenanthub.core.Fixtures.TenantData;
import dev.tenanthub.core.IntegrationTest;
import dev.tenanthub.core.TestTokens;
import dev.tenanthub.core.attachment.AttachmentRepository;
import dev.tenanthub.core.comment.CommentRepository;
import dev.tenanthub.core.project.ProjectRepository;
import dev.tenanthub.core.security.Action;
import dev.tenanthub.core.security.ClientScope;
import dev.tenanthub.core.security.Role;
import dev.tenanthub.core.task.Task;
import dev.tenanthub.core.task.TaskRepository;
import java.util.EnumSet;
import java.util.Set;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;

/**
 * Suíte de vazamento entre tenants (I-01, critério de aceite). Para todo endpoint do {@link
 * ApiCatalog}, um chamador do tenant GLOBEX, com permissão máxima e mandando o header {@code
 * X-Tenant-Id} da vítima, tenta alcançar os dados do tenant ACME. Nunca pode:
 *
 * <ul>
 *   <li>receber 2xx num endpoint que aponta para um recurso da vítima (espera 404, ou 403 se nem
 *       tiver permissão para a ação);
 *   <li>ver no corpo da resposta qualquer id, texto ou o tenant da vítima;
 *   <li>alterar ou apagar qualquer dado da vítima.
 * </ul>
 *
 * <p>Endpoint novo entra aqui automaticamente porque o catálogo é obrigatório
 * (EndpointAuthorizationIT).
 */
class TenantLeakIT extends IntegrationTest {

  private static final Pattern PLACEHOLDER = Pattern.compile("\\{([^}]+)}");

  @Autowired Fixtures fixtures;
  @Autowired ProjectRepository projects;
  @Autowired TaskRepository tasks;
  @Autowired CommentRepository comments;
  @Autowired AttachmentRepository attachments;
  @Autowired dev.tenanthub.core.webhook.WebhookEndpointRepository webhooks;

  record Attacker(Supplier<String> token, Set<Action> allowed) {}

  static Stream<Arguments> attempts() {
    var all = EnumSet.allOf(Action.class);
    var clientActions = EnumSet.copyOf(ClientScope.READ.actions());
    clientActions.addAll(ClientScope.WRITE.actions());
    var attackers =
        Stream.of(
            Named.of(
                "OWNER do globex",
                new Attacker(() -> TestTokens.user(GLOBEX, Role.OWNER.name()), all)),
            Named.of(
                "integração do globex",
                new Attacker(
                    () -> TestTokens.client(GLOBEX, "projects:read", "projects:write"),
                    clientActions)));
    return attackers.flatMap(
        a -> ApiCatalog.ENDPOINTS.stream().map(e -> Arguments.of(a, Named.of(e.toString(), e))));
  }

  @ParameterizedTest(name = "{0} → {1}")
  @MethodSource("attempts")
  void otherTenantsDataIsNeverReachable(Attacker attacker, Endpoint endpoint) throws Exception {
    TenantData victim = fixtures.create(ACME);
    fixtures.create(GLOBEX); // o atacante tem dados próprios: listagens não vêm vazias por acaso
    long victimProjects = as(ACME, () -> projects.count());

    String uri = endpoint.uri(victim.ids());
    var req =
        request(HttpMethod.valueOf(endpoint.method()), uri)
            .header("Authorization", bearer(attacker.token().get()))
            .header("X-Tenant-Id", ACME.toString());
    if (endpoint.body() != null) {
      req.contentType(MediaType.APPLICATION_JSON).content(endpoint.body());
    }
    var response = mvc.perform(req).andReturn().getResponse();
    int status = response.getStatus();
    // o ProblemDetail ecoa o path pedido (campo "instance"): eco do que o atacante mandou não é
    // vazamento
    String body = response.getContentAsString().replace(uri, "");

    boolean permitted = endpoint.action() == null || attacker.allowed().contains(endpoint.action());
    if (endpoint.path().contains("{member}")) {
      // titular é identidade global, não recurso do tenant: a operação roda só no tenant do
      // atacante
      assertThat(status).as("status").isEqualTo(permitted ? 200 : 403);
    } else if (endpoint.path().contains("{")) {
      assertThat(status).as("status").isEqualTo(permitted ? 404 : 403);
    } else {
      assertThat(status)
          .as("status")
          .isEqualTo(permitted ? (endpoint.method().equals("POST") ? 201 : 200) : 403);
    }
    assertThat(body)
        .doesNotContain(victim.marker())
        .doesNotContain(ACME.toString())
        .doesNotContain(victim.project().toString())
        .doesNotContain(victim.task().toString())
        .doesNotContain(victim.comment().toString())
        .doesNotContain(victim.attachment().toString());

    assertVictimUntouched(victim, victimProjects);
  }

  @Test
  void everyCatalogPlaceholderPointsAtAVictimResource() {
    var known = fixtures.create(ACME).ids().keySet();
    ApiCatalog.ENDPOINTS.forEach(
        e ->
            PLACEHOLDER
                .matcher(e.path())
                .results()
                .forEach(m -> assertThat(known).contains(m.group(1))));
  }

  private void assertVictimUntouched(TenantData v, long projectCount) {
    as(
        ACME,
        () -> {
          assertThat(projects.count()).isEqualTo(projectCount);
          assertThat(projects.findById(v.project()))
              .get()
              .satisfies(p -> assertThat(p.getName()).isEqualTo(v.marker()));
          assertThat(tasks.findById(v.task()))
              .get()
              .satisfies(
                  t -> {
                    assertThat(t.getTitle()).isEqualTo(v.marker());
                    assertThat(t.getStatus()).isEqualTo(Task.Status.OPEN);
                  });
          assertThat(comments.findById(v.comment()))
              .get()
              .satisfies(c -> assertThat(c.getBody()).isEqualTo(v.marker()));
          assertThat(attachments.findById(v.attachment())).isPresent();
          assertThat(webhooks.findById(v.webhook())).isPresent();
          assertThat(
                  comments.findByTaskId(
                      v.task(), org.springframework.data.domain.Pageable.unpaged()))
              .hasSize(1);
          assertThat(
                  attachments.findByTaskId(
                      v.task(), org.springframework.data.domain.Pageable.unpaged()))
              .hasSize(1);
          return null;
        });
  }
}
