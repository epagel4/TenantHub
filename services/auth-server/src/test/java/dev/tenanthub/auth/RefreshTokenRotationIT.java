package dev.tenanthub.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Refresh token rotativo do cliente público (S-04). A revogação da família no reuso é da Fase 6.
 */
class RefreshTokenRotationIT extends IntegrationTest {

  @Autowired PasswordEncoder encoder;

  @Test
  void eachRefreshIssuesANewTokenAndInvalidatesTheOldOne() throws Exception {
    String rt1 = userTokens("alice@acme.test", "acme").get("refresh_token").asText();

    var second = body(refresh(rt1));
    String rt2 = second.get("refresh_token").asText();
    assertThat(rt2).isNotBlank().isNotEqualTo(rt1);
    var access = verify(second.get("access_token").asText());
    assertThat(access.getStringClaim("tid")).isEqualTo(ACME.toString());
    assertThat(access.getStringListClaim("roles")).containsExactly("OWNER");

    var reuse = refresh(rt1);
    assertThat(reuse.getStatus()).isEqualTo(400);
    assertThat(error(reuse)).isEqualTo("invalid_grant");
  }

  @Test
  void anotherClientCannotUseTheRefreshToken() throws Exception {
    String rt = userTokens("alice@acme.test", "acme").get("refresh_token").asText();
    var response =
        mvc.perform(
                post("/oauth2/token")
                    .with(httpBasic(M2M, M2M_SECRET))
                    .param("grant_type", "refresh_token")
                    .param("refresh_token", rt))
            .andReturn()
            .getResponse();
    assertThat(response.getStatus()).isEqualTo(400);
    assertThat(error(response)).isIn("invalid_grant", "unauthorized_client");
  }

  @Test
  void unknownPublicClientCannotRefresh() throws Exception {
    String rt = userTokens("alice@acme.test", "acme").get("refresh_token").asText();
    var response =
        mvc.perform(
                post("/oauth2/token")
                    .param("grant_type", "refresh_token")
                    .param("client_id", "nope")
                    .param("refresh_token", rt))
            .andReturn()
            .getResponse();
    assertThat(response.getStatus()).isEqualTo(401);
    assertThat(error(response)).isEqualTo("invalid_client");
  }

  @Test
  void removedMemberCannotRefresh() throws Exception {
    UUID dave = UUID.randomUUID();
    jdbc.sql("INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?)")
        .params(dave, "dave@acme.test", encoder.encode(PASSWORD))
        .update();
    jdbc.sql("INSERT INTO memberships (user_id, tenant_id, role) VALUES (?, ?, 'MEMBER')")
        .params(dave, ACME)
        .update();
    String rt = userTokens("dave@acme.test", "acme").get("refresh_token").asText();

    jdbc.sql("DELETE FROM memberships WHERE user_id = ?").param(dave).update();

    var response = refresh(rt);
    assertThat(response.getStatus()).isEqualTo(400);
    assertThat(error(response)).isEqualTo("invalid_grant");
  }
}
