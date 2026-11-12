package dev.tenanthub.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;

/** Formulário de login (S-11, I-11) e cabeçalhos de segurança. */
class LoginSecurityIT extends IntegrationTest {

  @Test
  void loginWithoutCsrfTokenIsForbidden() throws Exception {
    var response =
        mvc.perform(
                post("/login")
                    .with(fromRandomIp())
                    .param("username", "alice@acme.test")
                    .param("password", PASSWORD))
            .andReturn()
            .getResponse();
    assertThat(response.getStatus()).isEqualTo(403);
  }

  @Test
  void sessionIdChangesOnLogin() throws Exception {
    var session = new MockHttpSession();
    String before = session.getId();
    mvc.perform(
        post("/login")
            .session(session)
            .with(csrf())
            .with(fromRandomIp())
            .param("username", "alice@acme.test")
            .param("password", PASSWORD));
    assertThat(session.getId()).isNotEqualTo(before);
  }

  @Test
  void wrongPasswordAndUnknownUserLookTheSame() throws Exception {
    String wrongPassword = loginFailure("alice@acme.test");
    String unknownUser = loginFailure("nobody@acme.test");
    assertThat(wrongPassword).isEqualTo("/login?error").isEqualTo(unknownUser);
  }

  private String loginFailure(String email) throws Exception {
    return mvc.perform(
            post("/login")
                .with(csrf())
                .with(fromRandomIp())
                .param("username", email)
                .param("password", "wrong"))
        .andReturn()
        .getResponse()
        .getRedirectedUrl();
  }

  @Test
  void loginPageSendsSecurityHeaders() throws Exception {
    var response = mvc.perform(get("/login")).andReturn().getResponse();
    assertThat(response.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
    assertThat(response.getHeader("X-Frame-Options")).isEqualTo("DENY");
    assertThat(response.getHeader("Cache-Control")).contains("no-store");
    assertThat(response.getHeader("Content-Security-Policy"))
        .contains("default-src 'none'")
        .contains("frame-ancestors 'none'")
        .contains("form-action 'self' http://127.0.0.1:5173")
        .doesNotContain("unsafe-inline");
  }
}
