package dev.tenanthub.auth.mfa;

import dev.tenanthub.auth.crypto.Aead;
import dev.tenanthub.auth.events.SecurityEvents;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.OptionalLong;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * MFA por TOTP (S-10). O segredo fica cifrado com a KEK (AAD = user id). Cada time-step só vale uma
 * vez: um código interceptado não pode ser reapresentado. Os códigos de recuperação valem uma vez
 * cada, e só o hash é guardado.
 */
@Service
public class MfaService {

  static final int RECOVERY_CODES = 10;

  public record Enrollment(String secret, String otpauthUri) {}

  private final JdbcClient jdbc;
  private final Aead aead;
  private final SecurityEvents events;
  private final Clock clock;
  private final SecureRandom random = new SecureRandom();

  public MfaService(JdbcClient jdbc, Aead aead, SecurityEvents events, Clock clock) {
    this.jdbc = jdbc;
    this.aead = aead;
    this.events = events;
    this.clock = clock;
  }

  /**
   * Gera um segredo novo, ainda inativo. Com MFA já ativo exige desativar antes (que pede o TOTP).
   */
  @Transactional
  public Enrollment startEnrollment(UUID user) {
    if (enabled(user)) {
      throw new ResponseStatusException(HttpStatus.CONFLICT, "MFA already enabled");
    }
    byte[] secret = new byte[20]; // 160 bits, o tamanho recomendado para HMAC-SHA1 (RFC 4226 §4)
    random.nextBytes(secret);
    jdbc.sql("UPDATE users SET mfa_secret_enc = ?, mfa_last_step = NULL WHERE id = ?")
        .params(aead.encrypt(secret, aad(user)), user)
        .update();
    String email =
        jdbc.sql("SELECT email FROM users WHERE id = ?").param(user).query(String.class).single();
    String b32 = Base32.encode(secret);
    String label =
        java.net.URLEncoder.encode("TenantHub:" + email, StandardCharsets.UTF_8)
            .replace("+", "%20");
    return new Enrollment(
        b32,
        "otpauth://totp/"
            + label
            + "?secret="
            + b32
            + "&issuer=TenantHub&algorithm=SHA1&digits=6&period=30");
  }

  /**
   * Confirma o cadastro com um código válido e devolve os códigos de recuperação (mostrados uma
   * vez).
   */
  @Transactional
  public List<String> activate(UUID user, String code) {
    if (enabled(user) || !consumeTotp(user, code)) {
      throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "invalid code");
    }
    jdbc.sql("UPDATE users SET mfa_enabled = true WHERE id = ?").param(user).update();
    jdbc.sql("DELETE FROM recovery_codes WHERE user_id = ?").param(user).update();
    var codes = new ArrayList<String>();
    for (int i = 0; i < RECOVERY_CODES; i++) {
      byte[] raw = new byte[10]; // 80 bits
      random.nextBytes(raw);
      String c = Base32.encode(raw); // 16 caracteres
      String formatted =
          c.substring(0, 4)
              + "-"
              + c.substring(4, 8)
              + "-"
              + c.substring(8, 12)
              + "-"
              + c.substring(12);
      codes.add(formatted);
      jdbc.sql("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)")
          .params(user, hashRecovery(formatted))
          .update();
    }
    events.record(SecurityEvents.Type.MFA_ENABLED, user, null, null);
    return codes;
  }

  @Transactional
  public void disable(UUID user, String code) {
    if (!enabled(user) || !verify(user, code)) {
      throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "invalid code");
    }
    jdbc.sql(
            "UPDATE users SET mfa_enabled = false, mfa_secret_enc = NULL, mfa_last_step = NULL WHERE id = ?")
        .param(user)
        .update();
    jdbc.sql("DELETE FROM recovery_codes WHERE user_id = ?").param(user).update();
    events.record(SecurityEvents.Type.MFA_DISABLED, user, null, null);
  }

  /** Segundo fator do login: TOTP de 6 dígitos ou código de recuperação. */
  @Transactional
  public boolean verify(UUID user, String code) {
    if (code == null) {
      return false;
    }
    String trimmed = code.strip();
    if (trimmed.matches("\\d{6}")) {
      return consumeTotp(user, trimmed);
    }
    int used =
        jdbc.sql(
                "UPDATE recovery_codes SET used_at = now() WHERE user_id = ? AND code_hash = ? AND used_at IS NULL")
            .params(user, hashRecovery(trimmed))
            .update();
    if (used == 1) {
      events.record(SecurityEvents.Type.RECOVERY_CODE_USED, user, null, null);
    }
    return used == 1;
  }

  public boolean enabled(UUID user) {
    return jdbc.sql("SELECT mfa_enabled FROM users WHERE id = ?")
        .param(user)
        .query(Boolean.class)
        .optional()
        .orElse(false);
  }

  /**
   * Aceita o código e avança o último passo de forma atômica: o mesmo passo nunca vale duas vezes.
   */
  private boolean consumeTotp(UUID user, String code) {
    byte[] enc =
        jdbc.sql("SELECT mfa_secret_enc FROM users WHERE id = ?")
            .param(user)
            .query(byte[].class)
            .optional()
            .orElse(null);
    if (enc == null) {
      return false;
    }
    OptionalLong step = Totp.matchingStep(aead.decrypt(enc, aad(user)), code, clock.instant());
    if (step.isEmpty()) {
      return false;
    }
    return jdbc.sql(
                "UPDATE users SET mfa_last_step = ? WHERE id = ? AND (mfa_last_step IS NULL OR mfa_last_step < ?)")
            .params(step.getAsLong(), user, step.getAsLong())
            .update()
        == 1;
  }

  static String hashRecovery(String code) {
    String normalized = code.replace("-", "").replace(" ", "").toUpperCase(Locale.ROOT);
    try {
      return HexFormat.of()
          .formatHex(
              MessageDigest.getInstance("SHA-256")
                  .digest(normalized.getBytes(StandardCharsets.US_ASCII)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static byte[] aad(UUID user) {
    return ("mfa:" + user).getBytes(StandardCharsets.UTF_8);
  }
}
