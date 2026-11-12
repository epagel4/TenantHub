package dev.tenanthub.core.privacy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tenanthub.core.Fixtures;
import dev.tenanthub.core.IntegrationTest;
import dev.tenanthub.core.TestTokens;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * LGPD no core: exportação do titular e anonimização com trilha de auditoria preservada (I-08,
 * E-06, R-04).
 */
class PrivacyIT extends IntegrationTest {

  @Autowired Fixtures fixtures;
  @Autowired JdbcTemplate jdbc;
  @Autowired ObjectMapper json;

  private final UUID tenant = UUID.randomUUID();
  private final String alice = "alice-" + UUID.randomUUID();
  private final String bob = "bob-" + UUID.randomUUID();

  private void comment(String subject, UUID task, String body) throws Exception {
    mvc.perform(
        post("/api/tasks/" + task + "/comments")
            .header("Authorization", bearer(TestTokens.user(tenant, "MEMBER", subject)))
            .header("X-Forwarded-For", "198.51.100.9")
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"body\":\"" + body + "\"}"));
  }

  private JsonNode exportOf(String subject) throws Exception {
    return json.readTree(
        mvc.perform(
                get("/api/privacy/me/export")
                    .header("Authorization", bearer(TestTokens.user(tenant, "MEMBER", subject))))
            .andReturn()
            .getResponse()
            .getContentAsString());
  }

  @Test
  void exportContainsTheSubjectsDataAndNobodyElses() throws Exception {
    var task = fixtures.create(tenant).task();
    comment(alice, task, "texto da alice");
    comment(bob, task, "texto do bob");

    var export = exportOf(alice);
    assertThat(export.get("subject").asText()).isEqualTo(alice);
    assertThat(export.get("comments").toString())
        .contains("texto da alice")
        .doesNotContain("texto do bob");
    assertThat(export.get("auditTrail").toString())
        .contains("198.51.100.9")
        .contains("POST /api/tasks/");
    assertThat(export.toString()).doesNotContain(bob);
  }

  @Test
  void subjectErasesOwnDataAndTheAuditChainStaysValid() throws Exception {
    var task = fixtures.create(tenant).task();
    comment(alice, task, "meu telefone é 11 99999-0000");
    comment(bob, task, "do bob");

    var r =
        mvc.perform(
                delete("/api/privacy/members/" + alice)
                    .header("Authorization", bearer(TestTokens.user(tenant, "MEMBER", alice))))
            .andReturn()
            .getResponse();
    assertThat(r.getStatus()).isEqualTo(200);
    assertThat(json.readTree(r.getContentAsString()).get("commentsRedacted").asInt()).isEqualTo(1);

    var export = exportOf(alice);
    assertThat(export.get("comments").toString())
        .doesNotContain("99999")
        .contains(PrivacyController.REDACTED);
    assertThat(
            as(
                tenant,
                () ->
                    jdbc.queryForObject(
                        "SELECT count(*) FROM comments WHERE body = 'do bob'", Integer.class)))
        .isEqualTo(1);
    // contexto (IP) da alice sumiu; eventos continuam e a cadeia é válida
    assertThat(
            as(
                tenant,
                () ->
                    jdbc.queryForObject(
                        "SELECT count(*) FROM audit_events e JOIN audit_event_context c ON c.event_id = e.id WHERE e.actor_id = ? AND e.action LIKE 'POST%'",
                        Integer.class, alice)))
        .isZero();
    var verification =
        json.readTree(
            mvc.perform(
                    get("/api/audit-events/verification")
                        .header("Authorization", bearer(TestTokens.user(tenant, "ADMIN"))))
                .andReturn()
                .getResponse()
                .getContentAsString());
    assertThat(verification.get("valid").asBoolean()).isTrue();
    assertThat(
            as(
                tenant,
                () ->
                    jdbc.queryForObject(
                        "SELECT count(*) FROM audit_events WHERE action LIKE 'DELETE /api/privacy/members/%'",
                        Integer.class)))
        .isEqualTo(1);
  }

  @Test
  void ownerHandlesRequestsButMembersCannotEraseOthers() throws Exception {
    var task = fixtures.create(tenant).task();
    comment(bob, task, "do bob");
    var denied =
        mvc.perform(
                delete("/api/privacy/members/" + bob)
                    .header("Authorization", bearer(TestTokens.user(tenant, "ADMIN", alice))))
            .andReturn()
            .getResponse();
    assertThat(denied.getStatus()).isEqualTo(403);
    assertThat(denied.getContentAsString()).contains("só o titular");
    assertThat(
            mvc.perform(
                    delete("/api/privacy/members/" + bob)
                        .header("Authorization", bearer(TestTokens.user(tenant, "OWNER"))))
                .andReturn()
                .getResponse()
                .getStatus())
        .isEqualTo(200);
  }

  @Test
  void integrationsHaveNoPrivacyRights() throws Exception {
    assertThat(
            mvc.perform(
                    get("/api/privacy/me/export")
                        .header(
                            "Authorization",
                            bearer(TestTokens.client(tenant, "projects:read", "projects:write"))))
                .andReturn()
                .getResponse()
                .getStatus())
        .isEqualTo(403);
  }
}
