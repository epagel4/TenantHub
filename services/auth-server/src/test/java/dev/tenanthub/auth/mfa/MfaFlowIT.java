package dev.tenanthub.auth.mfa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.fasterxml.jackson.databind.JsonNode;
import dev.tenanthub.auth.IntegrationTest;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * MFA ponta a ponta: cadastro pela API, login em duas etapas, replay, recuperação, bloqueio (S-10).
 */
class MfaFlowIT extends IntegrationTest {

  @Autowired PasswordEncoder encoder;

  record Enrolled(String email, UUID id, byte[] secret, JsonNode recoveryCodes) {}

  private String newUser() {
    String email = "mfa-" + UUID.randomUUID() + "@acme.test";
    UUID id = UUID.randomUUID();
    jdbc.sql("INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?)")
        .params(id, email, encoder.encode(PASSWORD))
        .update();
    jdbc.sql("INSERT INTO memberships (user_id, tenant_id, role) VALUES (?, ?, 'MEMBER')")
        .params(id, ACME)
        .update();
    return email;
  }

  private MockHttpServletResponse api(
      org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder req,
      String token,
      String json)
      throws Exception {
    return mvc.perform(
            req.header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .content(json))
        .andReturn()
        .getResponse();
  }

  private String now(byte[] secret) {
    return Totp.code(secret, Totp.step(Instant.now()), 6);
  }

  private String next(byte[] secret) {
    return Totp.code(secret, Totp.step(Instant.now()) + 1, 6);
  }

  private Enrolled enroll() throws Exception {
    String email = newUser();
    String token = userTokens(email, "acme").get("access_token").asText();
    var start =
        body(api(post("/api/me/mfa/enrollment"), token, "{\"password\":\"" + PASSWORD + "\"}"));
    assertThat(start.get("otpauthUri").asText())
        .startsWith("otpauth://totp/TenantHub%3A")
        .contains("issuer=TenantHub");
    byte[] secret = decodeBase32(start.get("secret").asText());
    var activated =
        api(post("/api/me/mfa/activation"), token, "{\"code\":\"" + now(secret) + "\"}");
    assertThat(activated.getStatus()).as(activated.getContentAsString()).isEqualTo(200);
    return new Enrolled(email, userId(email), secret, body(activated).get("recoveryCodes"));
  }

  /** POST /login com senha correta: com MFA ativo a sessão fica pendente e vai para /mfa. */
  private MockHttpSession passwordStep(String email) throws Exception {
    var session = new MockHttpSession();
    var r =
        mvc.perform(
                post("/login")
                    .session(session)
                    .with(csrf())
                    .with(fromRandomIp())
                    .param("username", email)
                    .param("password", PASSWORD))
            .andReturn()
            .getResponse();
    assertThat(r.getRedirectedUrl()).isEqualTo("/mfa");
    return session;
  }

  private MockHttpServletResponse secondFactor(MockHttpSession session, String code)
      throws Exception {
    return mvc.perform(
            post("/mfa").session(session).with(csrf()).with(fromRandomIp()).param("code", code))
        .andReturn()
        .getResponse();
  }

  @Test
  void loginWithMfaNeedsTheSecondFactorBeforeAnyCodeIsIssued() throws Exception {
    var user = enroll();
    var session = passwordStep(user.email());

    // senha certa ainda não basta: authorize manda de volta para /mfa, sem code
    String pkceChallenge = Pkce.random().challenge();
    var early =
        mvc.perform(
                authorizeRequest(session, "acme")
                    .accept(MediaType.TEXT_HTML)
                    .queryParam("code_challenge", pkceChallenge)
                    .queryParam("code_challenge_method", "S256"))
            .andReturn()
            .getResponse();
    assertThat(early.getRedirectedUrl()).isEqualTo("/mfa");

    assertThat(secondFactor(session, "000000").getRedirectedUrl()).isEqualTo("/mfa?error");
    String before = session.getId();
    assertThat(secondFactor(session, next(user.secret())).getRedirectedUrl())
        .doesNotContain("error");
    assertThat(session.getId()).as("id de sessão troca ao concluir o MFA").isNotEqualTo(before);

    var pkce = Pkce.random();
    var tokens = exchangeCode(authorize(session, "acme", pkce), pkce.verifier());
    assertThat(tokens.getStatus()).isEqualTo(200);
  }

  @Test
  void theSameTotpCodeIsAcceptedOnlyOnce() throws Exception {
    var user = enroll();
    String code = next(user.secret());
    assertThat(secondFactor(passwordStep(user.email()), code).getRedirectedUrl())
        .doesNotContain("error");
    assertThat(secondFactor(passwordStep(user.email()), code).getRedirectedUrl())
        .isEqualTo("/mfa?error");
  }

  @Test
  void recoveryCodesWorkOnceEach() throws Exception {
    var user = enroll();
    assertThat(user.recoveryCodes()).hasSize(10);
    String code = user.recoveryCodes().get(0).asText();
    assertThat(code).matches("[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}");
    assertThat(secondFactor(passwordStep(user.email()), code.toLowerCase()).getRedirectedUrl())
        .doesNotContain("error");
    assertThat(secondFactor(passwordStep(user.email()), code).getRedirectedUrl())
        .isEqualTo("/mfa?error");
    assertThat(
            jdbc.sql("SELECT count(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL")
                .param(user.id())
                .query(Integer.class)
                .single())
        .isEqualTo(9);
  }

  @Test
  void repeatedSecondFactorFailuresEndTheSessionAndLockTheAccount() throws Exception {
    var user = enroll();
    var session = passwordStep(user.email());
    assertThat(secondFactor(session, "000000").getRedirectedUrl()).isEqualTo("/mfa?error");
    assertThat(secondFactor(session, "000001").getRedirectedUrl()).isEqualTo("/mfa?error");
    assertThat(secondFactor(session, "000002").getRedirectedUrl()).isEqualTo("/login?error");
    assertThat(session.isInvalid()).isTrue();

    // mais duas sessões erradas completam 5 falhas: a conta bloqueia mesmo com a senha certa
    var second = passwordStep(user.email());
    secondFactor(second, "000003");
    secondFactor(second, "000004");
    var locked =
        mvc.perform(
                post("/login")
                    .with(csrf())
                    .with(fromRandomIp())
                    .param("username", user.email())
                    .param("password", PASSWORD))
            .andReturn()
            .getResponse();
    assertThat(locked.getRedirectedUrl()).isEqualTo("/login?error");
  }

  @Test
  void enrollmentAndRemovalNeedMoreThanAnAccessToken() throws Exception {
    var user = enroll();
    String token = token(user);
    assertThat(
            api(post("/api/me/mfa/enrollment"), token, "{\"password\":\"" + PASSWORD + "\"}")
                .getStatus())
        .as("não troca o segredo com MFA ativo")
        .isEqualTo(409);
    assertThat(
            api(
                    delete("/api/me/mfa"),
                    token,
                    "{\"password\":\"wrong\",\"code\":\"" + next(user.secret()) + "\"}")
                .getStatus())
        .isEqualTo(403);
    assertThat(
            api(
                    delete("/api/me/mfa"),
                    token,
                    "{\"password\":\"" + PASSWORD + "\",\"code\":\"123456\"}")
                .getStatus())
        .isEqualTo(422);
    assertThat(
            api(
                    delete("/api/me/mfa"),
                    token,
                    "{\"password\":\"" + PASSWORD + "\",\"code\":\"" + next(user.secret()) + "\"}")
                .getStatus())
        .isEqualTo(204);
    assertThat(
            jdbc.sql("SELECT type FROM security_events WHERE user_id = ? ORDER BY id")
                .param(user.id())
                .query(String.class)
                .list())
        .contains("MFA_ENABLED", "MFA_DISABLED");
  }

  @Test
  void secretIsEncryptedAtRest() throws Exception {
    var user = enroll();
    byte[] stored =
        jdbc.sql("SELECT mfa_secret_enc FROM users WHERE id = ?")
            .param(user.id())
            .query(byte[].class)
            .single();
    assertThat(new String(stored, java.nio.charset.StandardCharsets.ISO_8859_1))
        .doesNotContain(new String(user.secret(), java.nio.charset.StandardCharsets.ISO_8859_1));
    assertThat(stored.length).isGreaterThan(user.secret().length + 12);
  }

  @Test
  void mfaPageIsOnlyForAPendingSession() throws Exception {
    assertThat(
            mvc.perform(get("/mfa").accept(MediaType.TEXT_HTML))
                .andReturn()
                .getResponse()
                .getRedirectedUrl())
        .endsWith("/login");
    var fullyLoggedIn = login("alice@acme.test");
    assertThat(
            mvc.perform(get("/mfa").session(fullyLoggedIn)).andReturn().getResponse().getStatus())
        .isEqualTo(403);
  }

  private String token(Enrolled user) throws Exception {
    // código de recuperação: não gasta o próximo time-step, que o teste usa para desativar
    var session = passwordStep(user.email());
    secondFactor(session, user.recoveryCodes().get(9).asText());
    var pkce = Pkce.random();
    return body(exchangeCode(authorize(session, "acme", pkce), pkce.verifier()))
        .get("access_token")
        .asText();
  }

  private static byte[] decodeBase32(String s) {
    String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    var out = new java.io.ByteArrayOutputStream();
    int buffer = 0, bits = 0;
    for (char c : s.toCharArray()) {
      buffer = (buffer << 5) | alphabet.indexOf(c);
      bits += 5;
      if (bits >= 8) {
        out.write((buffer >> (bits - 8)) & 0xff);
        bits -= 8;
      }
    }
    return out.toByteArray();
  }
}
