package dev.tenanthub.auth.login;

import dev.tenanthub.auth.events.SecurityEvents;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * Bloqueio progressivo por conta (S-01, D-04). A partir de {@link #THRESHOLD} falhas seguidas, a
 * conta fica bloqueada por 1 min, depois 2, 4... até {@link #MAX_LOCK}. Nunca é permanente, para um
 * atacante não poder trancar a vítima de vez. Falhas de senha e de MFA contam no mesmo contador, e
 * ele só zera depois da autenticação completa (senha + MFA).
 */
@Component
public class LoginAttempts {

  public static final int THRESHOLD = 5;
  static final Duration FIRST_LOCK = Duration.ofMinutes(1);
  static final Duration MAX_LOCK = Duration.ofMinutes(30);

  private final JdbcClient jdbc;
  private final SecurityEvents events;
  private final Clock clock;

  public LoginAttempts(JdbcClient jdbc, SecurityEvents events, Clock clock) {
    this.jdbc = jdbc;
    this.events = events;
    this.clock = clock;
  }

  public static Duration lockFor(int failures) {
    if (failures < THRESHOLD) {
      return Duration.ZERO;
    }
    int exponent = Math.min(failures - THRESHOLD, 10);
    Duration d = FIRST_LOCK.multipliedBy(1L << exponent);
    return d.compareTo(MAX_LOCK) > 0 ? MAX_LOCK : d;
  }

  /** Conta inexistente não gera linha nem evento com id: o comportamento externo é o mesmo. */
  public void recordFailure(String email, SecurityEvents.Type type) {
    var row =
        jdbc.sql(
                "UPDATE users SET failed_attempts = failed_attempts + 1 WHERE lower(email) = lower(?)"
                    + " RETURNING id, failed_attempts")
            .param(email)
            .query((rs, i) -> new Object[] {rs.getObject(1, UUID.class), rs.getInt(2)})
            .optional();
    if (row.isEmpty()) {
      return;
    }
    UUID id = (UUID) row.get()[0];
    int failures = (int) row.get()[1];
    events.record(type, id, null, "falha " + failures);
    Duration lock = lockFor(failures);
    if (!lock.isZero()) {
      Instant until = clock.instant().plus(lock);
      jdbc.sql("UPDATE users SET locked_until = ? WHERE id = ?")
          .params(Timestamp.from(until), id)
          .update();
      events.record(SecurityEvents.Type.ACCOUNT_LOCKED, id, null, "bloqueada até " + until);
    }
  }

  public void recordSuccess(String email) {
    var id =
        jdbc.sql(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE lower(email) = lower(?) RETURNING id")
            .param(email)
            .query(UUID.class)
            .optional();
    id.ifPresent(u -> events.record(SecurityEvents.Type.LOGIN_SUCCESS, u, null, null));
  }
}
