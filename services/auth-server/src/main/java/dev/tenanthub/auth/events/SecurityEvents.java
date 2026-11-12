package dev.tenanthub.auth.events;

import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/** Registro append-only de eventos de identidade (R-03). Nunca grava segredos nem tokens. */
@Component
public class SecurityEvents {

  public enum Type {
    LOGIN_FAILURE,
    ACCOUNT_LOCKED,
    LOGIN_SUCCESS,
    MFA_FAILURE,
    MFA_ENABLED,
    MFA_DISABLED,
    RECOVERY_CODE_USED,
    TOKEN_REUSE_DETECTED,
    DATA_EXPORTED,
    ACCOUNT_ERASED
  }

  private final JdbcClient jdbc;

  public SecurityEvents(JdbcClient jdbc) {
    this.jdbc = jdbc;
  }

  public void record(Type type, UUID userId, String clientId, String detail) {
    jdbc.sql(
            "INSERT INTO security_events (type, user_id, client_id, ip, detail) VALUES (?, ?, ?, ?, ?)")
        .params(type.name(), userId, clientId, currentIp(), detail)
        .update();
  }

  // Endereço da conexão: X-Forwarded-For só será confiável atrás de proxy conhecido (T-07).
  private static String currentIp() {
    return RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes a
        ? a.getRequest().getRemoteAddr()
        : null;
  }
}
