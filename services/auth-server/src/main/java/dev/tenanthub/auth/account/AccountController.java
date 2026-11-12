package dev.tenanthub.auth.account;

import dev.tenanthub.auth.events.SecurityEvents;
import dev.tenanthub.auth.login.LoginAttempts;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Direitos do titular sobre a identidade (LGPD art. 18): exportar e eliminar. Os dados de conteúdo
 * por tenant ficam no core-service ({@code /api/privacy/**}).
 *
 * <p>A eliminação anonimiza em vez de apagar a linha. O UUID continua existindo para as trilhas de
 * auditoria e os registros de criação, mas sem e-mail, senha, MFA, pertencimentos, sessões ou IPs,
 * ele não identifica mais ninguém. Exige a senha, para que um access token roubado não baste
 * (E-06).
 */
@RestController
@RequestMapping("/api/account")
class AccountController {

  record Confirmation(@NotBlank @Size(max = 200) String password) {}

  private final JdbcClient jdbc;
  private final PasswordEncoder encoder;
  private final LoginAttempts attempts;
  private final SecurityEvents events;
  private final Clock clock;
  private final SecureRandom random = new SecureRandom();

  AccountController(
      JdbcClient jdbc,
      PasswordEncoder encoder,
      LoginAttempts attempts,
      SecurityEvents events,
      Clock clock) {
    this.jdbc = jdbc;
    this.encoder = encoder;
    this.attempts = attempts;
    this.events = events;
    this.clock = clock;
  }

  @GetMapping("/export")
  @Transactional
  Map<String, Object> export(@AuthenticationPrincipal Jwt jwt) {
    UUID user = user(jwt);
    var out = new LinkedHashMap<String, Object>();
    out.put("exportedAt", clock.instant());
    out.put(
        "account",
        jdbc.sql("SELECT id, email, created_at, mfa_enabled FROM users WHERE id = ?")
            .param(user)
            .query()
            .singleRow());
    out.put(
        "memberships",
        jdbc.sql(
                "SELECT t.slug AS tenant, m.role FROM memberships m JOIN tenants t ON t.id = m.tenant_id WHERE m.user_id = ?")
            .param(user)
            .query()
            .listOfRows());
    out.put(
        "apiKeysCreated",
        jdbc.sql(
                "SELECT k.id, k.name, t.slug AS tenant, k.created_at, k.revoked_at FROM api_keys k JOIN tenants t ON t.id = k.tenant_id WHERE k.created_by = ?")
            .param(user)
            .query()
            .listOfRows());
    out.put(
        "securityEvents",
        jdbc.sql(
                "SELECT type, occurred_at, ip, detail FROM security_events WHERE user_id = ? ORDER BY id")
            .param(user)
            .query()
            .listOfRows());
    events.record(SecurityEvents.Type.DATA_EXPORTED, user, null, null);
    return out;
  }

  @DeleteMapping
  @ResponseStatus(HttpStatus.NO_CONTENT)
  @Transactional
  void erase(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody Confirmation in) {
    UUID user = user(jwt);
    var row =
        jdbc.sql("SELECT email, password_hash FROM users WHERE id = ? AND enabled FOR UPDATE")
            .param(user)
            .query((rs, i) -> new String[] {rs.getString(1), rs.getString(2)})
            .optional()
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.FORBIDDEN));
    if (!encoder.matches(in.password(), row[1])) {
      attempts.recordFailure(row[0], SecurityEvents.Type.LOGIN_FAILURE);
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "password confirmation failed");
    }
    List<String> soleOwnerOf =
        jdbc.sql(
                """
                SELECT t.slug FROM memberships m JOIN tenants t ON t.id = m.tenant_id
                 WHERE m.user_id = ? AND m.role = 'OWNER'
                   AND (SELECT count(*) FROM memberships o WHERE o.tenant_id = m.tenant_id AND o.role = 'OWNER') = 1
                """)
            .param(user)
            .query(String.class)
            .list();
    if (!soleOwnerOf.isEmpty()) {
      // governança: um tenant nunca fica sem dono, nem por eliminação de conta
      throw new ResponseStatusException(
          HttpStatus.CONFLICT, "transfira a propriedade antes: " + soleOwnerOf);
    }
    jdbc.sql("DELETE FROM oauth2_authorization WHERE principal_name = ?")
        .param(row[0])
        .update(); // sessões e tokens
    jdbc.sql("DELETE FROM memberships WHERE user_id = ?").param(user).update();
    jdbc.sql("DELETE FROM recovery_codes WHERE user_id = ?").param(user).update();
    byte[] noise = new byte[32];
    random.nextBytes(noise);
    jdbc.sql(
            """
            UPDATE users SET email = ?, password_hash = ?, enabled = false, mfa_enabled = false,
                   mfa_secret_enc = NULL, mfa_last_step = NULL, failed_attempts = 0, locked_until = NULL
             WHERE id = ?
            """)
        .params(
            "erased-" + user + "@invalid",
            encoder.encode(java.util.HexFormat.of().formatHex(noise)),
            user)
        .update();
    // o próprio evento de eliminação também perde o IP: nada fica associável ao titular
    events.record(SecurityEvents.Type.ACCOUNT_ERASED, user, null, null);
    jdbc.sql("UPDATE security_events SET ip = NULL WHERE user_id = ?").param(user).update();
  }

  private static UUID user(Jwt jwt) {
    try {
      return UUID.fromString(jwt.getSubject());
    } catch (IllegalArgumentException e) {
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "only users have accounts");
    }
  }
}
