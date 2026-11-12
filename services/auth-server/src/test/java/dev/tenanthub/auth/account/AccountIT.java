package dev.tenanthub.auth.account;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import dev.tenanthub.auth.IntegrationTest;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.crypto.password.PasswordEncoder;

/** LGPD na identidade: exportação e eliminação (anonimização) da conta (I-08, E-06). */
class AccountIT extends IntegrationTest {

  @Autowired PasswordEncoder encoder;

  private String newMember() {
    String email = "lgpd-" + UUID.randomUUID() + "@acme.test";
    UUID id = UUID.randomUUID();
    jdbc.sql("INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?)")
        .params(id, email, encoder.encode(PASSWORD))
        .update();
    jdbc.sql("INSERT INTO memberships (user_id, tenant_id, role) VALUES (?, ?, 'MEMBER')")
        .params(id, ACME)
        .update();
    return email;
  }

  private MockHttpServletResponse erase(String token, String password) throws Exception {
    return mvc.perform(
            delete("/api/account")
                .header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"password\":\"" + password + "\"}"))
        .andReturn()
        .getResponse();
  }

  @Test
  void exportHasTheSubjectsIdentityDataButNoSecrets() throws Exception {
    String email = newMember();
    String token = userTokens(email, "acme").get("access_token").asText();
    var r =
        mvc.perform(get("/api/account/export").header("Authorization", "Bearer " + token))
            .andReturn()
            .getResponse();
    assertThat(r.getStatus()).isEqualTo(200);
    var body = body(r);
    assertThat(body.at("/account/email").asText()).isEqualTo(email);
    assertThat(body.get("memberships").toString()).contains("acme", "MEMBER");
    assertThat(body.get("securityEvents").toString()).contains("LOGIN_SUCCESS");
    assertThat(r.getContentAsString()).doesNotContain("argon2", "password", "mfa_secret");
  }

  @Test
  void erasureAnonymizesTheIdentityAndEndsEverySession() throws Exception {
    String email = newMember();
    UUID id = userId(email);
    var tokens = userTokens(email, "acme");
    String access = tokens.get("access_token").asText();

    assertThat(erase(access, "wrong").getStatus()).isEqualTo(403);
    assertThat(erase(access, PASSWORD).getStatus()).isEqualTo(204);

    var row =
        jdbc.sql("SELECT email, enabled, mfa_enabled FROM users WHERE id = ?")
            .param(id)
            .query()
            .singleRow();
    assertThat(row.get("email")).isEqualTo("erased-" + id + "@invalid");
    assertThat(row.get("enabled")).isEqualTo(false);
    assertThat(
            jdbc.sql("SELECT count(*) FROM memberships WHERE user_id = ?")
                .param(id)
                .query(Integer.class)
                .single())
        .isZero();
    assertThat(
            jdbc.sql("SELECT count(*) FROM security_events WHERE user_id = ? AND ip IS NOT NULL")
                .param(id)
                .query(Integer.class)
                .single())
        .isZero();
    assertThat(
            jdbc.sql("SELECT type FROM security_events WHERE user_id = ? ORDER BY id DESC LIMIT 1")
                .param(id)
                .query(String.class)
                .single())
        .isEqualTo("ACCOUNT_ERASED");

    // refresh e login deixam de funcionar
    assertThat(refresh(tokens.get("refresh_token").asText()).getStatus()).isEqualTo(400);
    var login =
        mvc.perform(
                post("/login")
                    .with(csrf())
                    .with(fromRandomIp())
                    .param("username", email)
                    .param("password", PASSWORD))
            .andReturn()
            .getResponse();
    assertThat(login.getRedirectedUrl()).isEqualTo("/login?error");
  }

  @Test
  void theOnlyOwnerOfATenantCannotEraseTheAccount() throws Exception {
    String alice = userTokens("alice@acme.test", "acme").get("access_token").asText();
    var r = erase(alice, PASSWORD);
    assertThat(r.getStatus()).isEqualTo(409);
    assertThat(r.getContentAsString()).contains("acme");
    assertThat(
            jdbc.sql("SELECT enabled FROM users WHERE email = 'alice@acme.test'")
                .query(Boolean.class)
                .single())
        .isTrue();
  }

  @Test
  void integrationsHaveNoAccount() throws Exception {
    String m2m =
        body(mvc.perform(
                    post("/oauth2/token")
                        .with(
                            org.springframework.security.test.web.servlet.request
                                .SecurityMockMvcRequestPostProcessors.httpBasic(M2M, M2M_SECRET))
                        .param("grant_type", "client_credentials")
                        .param("scope", "projects:read"))
                .andReturn()
                .getResponse())
            .get("access_token")
            .asText();
    assertThat(
            mvc.perform(get("/api/account/export").header("Authorization", "Bearer " + m2m))
                .andReturn()
                .getResponse()
                .getStatus())
        .isEqualTo(403);
  }
}
