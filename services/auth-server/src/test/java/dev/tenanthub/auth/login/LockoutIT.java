package dev.tenanthub.auth.login;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import dev.tenanthub.auth.IntegrationTest;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.WebAttributes;

/** Bloqueio progressivo por conta e rate limit por IP (S-01, D-03, D-04, I-11). */
class LockoutIT extends IntegrationTest {

  @Autowired PasswordEncoder encoder;

  private String newUser() {
    String email = "lock-" + UUID.randomUUID() + "@acme.test";
    jdbc.sql("INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?)")
        .params(UUID.randomUUID(), email, encoder.encode(PASSWORD))
        .update();
    return email;
  }

  private MockHttpServletResponse attempt(String email, String password, MockHttpSession session)
      throws Exception {
    return mvc.perform(
            post("/login")
                .session(session)
                .with(csrf())
                .with(fromRandomIp())
                .param("username", email)
                .param("password", password))
        .andReturn()
        .getResponse();
  }

  private String shownError(MockHttpSession session) {
    var e = (Exception) session.getAttribute(WebAttributes.AUTHENTICATION_EXCEPTION);
    return e == null ? null : e.getMessage();
  }

  @ParameterizedTest(name = "{0} falhas → {1}")
  @CsvSource({"4, PT0S", "5, PT1M", "6, PT2M", "7, PT4M", "9, PT16M", "10, PT30M", "50, PT30M"})
  void lockGrowsExponentiallyUpToACap(int failures, Duration expected) {
    assertThat(LoginAttempts.lockFor(failures)).isEqualTo(expected);
  }

  @Test
  void fiveFailuresLockTheAccountEvenForTheRightPassword() throws Exception {
    String email = newUser();
    for (int i = 0; i < LoginAttempts.THRESHOLD; i++) {
      assertThat(attempt(email, "wrong", new MockHttpSession()).getRedirectedUrl())
          .isEqualTo("/login?error");
    }
    var lockedSession = new MockHttpSession();
    assertThat(attempt(email, PASSWORD, lockedSession).getRedirectedUrl())
        .isEqualTo("/login?error");

    var wrongSession = new MockHttpSession();
    attempt("nobody-" + UUID.randomUUID() + "@acme.test", "wrong", wrongSession);
    assertThat(shownError(lockedSession))
        .as("mesma mensagem para bloqueio e credencial errada")
        .isEqualTo(shownError(wrongSession))
        .isEqualTo(LoginHandlers.GENERIC_ERROR);

    Timestamp until =
        jdbc.sql("SELECT locked_until FROM users WHERE email = ?")
            .param(email)
            .query(Timestamp.class)
            .single();
    assertThat(until.toInstant())
        .isBetween(Instant.now().plusSeconds(50), Instant.now().plusSeconds(61));
    assertThat(
            jdbc.sql(
                    "SELECT count(*) FROM security_events e JOIN users u ON u.id = e.user_id WHERE u.email = ? AND e.type = 'ACCOUNT_LOCKED'")
                .param(email)
                .query(Integer.class)
                .single())
        .isEqualTo(1);
  }

  @Test
  void lockExpiresAndASuccessfulLoginResetsTheCounter() throws Exception {
    String email = newUser();
    for (int i = 0; i < LoginAttempts.THRESHOLD; i++) {
      attempt(email, "wrong", new MockHttpSession());
    }
    jdbc.sql("UPDATE users SET locked_until = now() - interval '1 second' WHERE email = ?")
        .param(email)
        .update();

    assertThat(attempt(email, PASSWORD, new MockHttpSession()).getRedirectedUrl())
        .doesNotContain("error");
    assertThat(
            jdbc.sql("SELECT failed_attempts FROM users WHERE email = ?")
                .param(email)
                .query(Integer.class)
                .single())
        .isZero();
  }

  @Test
  void attemptsDuringTheLockDoNotExtendIt() throws Exception {
    String email = newUser();
    for (int i = 0; i < LoginAttempts.THRESHOLD; i++) {
      attempt(email, "wrong", new MockHttpSession());
    }
    for (int i = 0; i < 3; i++) {
      attempt(email, "wrong", new MockHttpSession());
    }
    assertThat(
            jdbc.sql("SELECT failed_attempts FROM users WHERE email = ?")
                .param(email)
                .query(Integer.class)
                .single())
        .isEqualTo(LoginAttempts.THRESHOLD);
  }

  @Test
  void unknownUsersLeaveNoTrace() throws Exception {
    long before = jdbc.sql("SELECT count(*) FROM users").query(Long.class).single();
    attempt("ghost-" + UUID.randomUUID() + "@acme.test", "wrong", new MockHttpSession());
    assertThat(jdbc.sql("SELECT count(*) FROM users").query(Long.class).single()).isEqualTo(before);
  }

  @Test
  void tooManyLoginPostsFromOneIpGet429BeforeAnyPasswordCheck() throws Exception {
    String ip = "192.0.2." + (1 + new java.util.Random().nextInt(250));
    int statusOf11th = 0;
    for (int i = 0; i < 11; i++) {
      statusOf11th =
          mvc.perform(
                  post("/login")
                      .with(csrf())
                      .with(
                          r -> {
                            r.setRemoteAddr(ip);
                            return r;
                          })
                      .param("username", "spray-" + i + "@acme.test")
                      .param("password", "x"))
              .andReturn()
              .getResponse()
              .getStatus();
    }
    assertThat(statusOf11th).isEqualTo(429);
  }
}
