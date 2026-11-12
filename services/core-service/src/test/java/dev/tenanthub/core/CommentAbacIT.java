package dev.tenanthub.core;

import static dev.tenanthub.core.TestTokens.ACME;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;

/** A regra "só o autor edita nas primeiras 24 h" ponta a ponta, com motivo no 403 (E-01, E-05). */
class CommentAbacIT extends IntegrationTest {

  @Autowired Fixtures fixtures;
  @Autowired JdbcTemplate jdbc;
  @Autowired ObjectMapper json;

  private final String alice = TestTokens.user(ACME, "MEMBER", "alice");
  private final String bob = TestTokens.user(ACME, "MEMBER", "bob");
  private final String admin = TestTokens.user(ACME, "ADMIN", "carol");

  private UUID aliceComment() throws Exception {
    var task = fixtures.create(ACME).task();
    var body =
        mvc.perform(
                post("/api/tasks/" + task + "/comments")
                    .header("Authorization", bearer(alice))
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("{\"body\":\"original\"}"))
            .andExpect(status().isCreated())
            .andReturn()
            .getResponse()
            .getContentAsString();
    return UUID.fromString(json.readTree(body).get("id").asText());
  }

  private org.springframework.test.web.servlet.ResultActions edit(String token, UUID id)
      throws Exception {
    return mvc.perform(
        put("/api/comments/" + id)
            .header("Authorization", bearer(token))
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"body\":\"editado\"}"));
  }

  private void age(UUID comment, String interval) {
    as(
        ACME,
        () ->
            jdbc.update(
                "UPDATE comments SET created_at = now() - ?::interval WHERE id = ?",
                interval,
                comment));
  }

  @Test
  void authorEditsWithinTheWindow() throws Exception {
    UUID id = aliceComment();
    edit(alice, id)
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.body").value("editado"))
        .andExpect(jsonPath("$.editedAt").isNotEmpty());
  }

  @Test
  void someoneElseCannotEditEvenAsAdmin() throws Exception {
    UUID id = aliceComment();
    edit(bob, id)
        .andExpect(status().isForbidden())
        .andExpect(
            jsonPath("$.detail").value("nenhuma regra permite COMMENT_UPDATE: autor, < 24 h"));
    edit(admin, id).andExpect(status().isForbidden());
  }

  @Test
  void authorLosesEditAndDeleteAfter24Hours() throws Exception {
    UUID id = aliceComment();
    age(id, "24 hours");
    edit(alice, id).andExpect(status().isForbidden());
    mvc.perform(delete("/api/comments/" + id).header("Authorization", bearer(alice)))
        .andExpect(status().isForbidden());
  }

  @Test
  void adminModeratesAnyCommentAtAnyAge() throws Exception {
    UUID id = aliceComment();
    age(id, "30 days");
    mvc.perform(delete("/api/comments/" + id).header("Authorization", bearer(bob)))
        .andExpect(status().isForbidden());
    mvc.perform(delete("/api/comments/" + id).header("Authorization", bearer(admin)))
        .andExpect(status().isNoContent());
  }

  @Test
  void clientCannotEditCommentsEvenItsOwn() throws Exception {
    var task = fixtures.create(ACME).task();
    String client = TestTokens.client(ACME, "projects:write");
    var body =
        mvc.perform(
                post("/api/tasks/" + task + "/comments")
                    .header("Authorization", bearer(client))
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("{\"body\":\"bot\"}"))
            .andExpect(status().isCreated())
            .andReturn()
            .getResponse()
            .getContentAsString();
    edit(client, UUID.fromString(json.readTree(body).get("id").asText()))
        .andExpect(status().isForbidden());
  }
}
