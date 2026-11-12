package dev.tenanthub.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletResponse;

/** Client Credentials para integrações M2M (S-08, E-03, E-06). */
class ClientCredentialsFlowIT extends IntegrationTest {

  private MockHttpServletResponse token(String secret, String scope) throws Exception {
    return mvc.perform(
            post("/oauth2/token")
                .with(httpBasic(M2M, secret))
                .param("grant_type", "client_credentials")
                .param("scope", scope))
        .andReturn()
        .getResponse();
  }

  @Test
  void issuesATokenBoundToTheClientsTenantWithoutUserRoles() throws Exception {
    var response = body(token(M2M_SECRET, "projects:read"));

    var access = verify(response.get("access_token").asText());
    assertThat(access.getSubject()).isEqualTo(M2M);
    assertThat(access.getAudience()).containsExactly("tenanthub-api");
    assertThat(access.getStringClaim("tid")).isEqualTo(ACME.toString());
    assertThat(access.getStringClaim("plan")).isEqualTo("PRO");
    assertThat(access.getStringListClaim("scope")).containsExactly("projects:read");
    assertThat(access.getClaim("roles")).isNull();
    assertThat(response.has("refresh_token")).isFalse();
  }

  @Test
  void wrongSecretIsRejected() throws Exception {
    var response = token("wrong", "projects:read");
    assertThat(response.getStatus()).isEqualTo(401);
    assertThat(error(response)).isEqualTo("invalid_client");
  }

  @Test
  void scopeNotGrantedToTheClientIsRejected() throws Exception {
    var response = token(M2M_SECRET, "admin");
    assertThat(response.getStatus()).isEqualTo(400);
    assertThat(error(response)).isEqualTo("invalid_scope");
  }

  @Test
  void publicClientCannotUseClientCredentials() throws Exception {
    var response =
        mvc.perform(
                post("/oauth2/token")
                    .param("grant_type", "client_credentials")
                    .param("client_id", SPA))
            .andReturn()
            .getResponse();
    // Sem credencial reconhecível o filtro de cliente nem tenta autenticar: 401 sem token.
    assertThat(response.getStatus()).isEqualTo(401);
    assertThat(response.getContentAsString()).doesNotContain("access_token");
  }
}
