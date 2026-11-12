package dev.tenanthub.auth.token;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Histórico de refresh consumidos só importa enquanto o token poderia estar válido. */
@Component
class TokenHistoryCleanup {

  /** Maior TTL de refresh token configurado (8 h), com folga. */
  static final Duration RETENTION = Duration.ofDays(1);

  private final JdbcClient jdbc;
  private final Clock clock;

  TokenHistoryCleanup(JdbcClient jdbc, Clock clock) {
    this.jdbc = jdbc;
    this.clock = clock;
  }

  @Scheduled(fixedDelay = 3_600_000)
  void purge() {
    jdbc.sql("DELETE FROM refresh_token_history WHERE consumed_at < ?")
        .param(Timestamp.from(clock.instant().minus(RETENTION)))
        .update();
  }
}
