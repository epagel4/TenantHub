package dev.tenanthub.auth.apikeys;

import dev.tenanthub.auth.members.MemberAction;
import dev.tenanthub.auth.members.MembershipPolicies.Change;
import dev.tenanthub.auth.members.MembershipService;
import dev.tenanthub.auth.mfa.Base32;
import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * API keys (S-05, ADR-0004). Formato {@code th_live_<id 12>_<segredo 52>} em base32 minúsculo: o
 * prefixo fixo permite secret scanning (GitHub, gitleaks), o id serve para a busca sem varrer
 * hashes, e o segredo tem 256 bits, dos quais só o hash Argon2id é guardado.
 */
@Service
public class ApiKeys {

  public static final String PREFIX = "th_live_";
  static final Pattern FORMAT = Pattern.compile("th_live_([a-z2-7]{12})_([a-z2-7]{52})");

  /** Integrações nunca recebem escopos de administração (E-03). */
  static final Set<String> ALLOWED_SCOPES = Set.of("projects:read", "projects:write");

  public record ApiKey(
      String id,
      UUID tenantId,
      String name,
      List<String> scopes,
      Instant createdAt,
      Instant expiresAt,
      Instant revokedAt,
      Instant lastUsedAt) {}

  public record Created(ApiKey key, String secret) {}

  private final JdbcClient jdbc;
  private final PasswordEncoder encoder;
  private final MembershipService members;
  private final Clock clock;
  private final SecureRandom random = new SecureRandom();

  public ApiKeys(JdbcClient jdbc, PasswordEncoder encoder, MembershipService members, Clock clock) {
    this.jdbc = jdbc;
    this.encoder = encoder;
    this.members = members;
    this.clock = clock;
  }

  @Transactional
  public Created create(
      UUID actor, UUID tenant, String name, List<String> scopes, Integer expiresInDays) {
    authorize(MemberAction.API_KEY_CREATE, actor, tenant);
    if (scopes.isEmpty() || !ALLOWED_SCOPES.containsAll(scopes)) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "allowed scopes: " + ALLOWED_SCOPES);
    }
    String id = token(8).substring(0, 12);
    String secret = token(32);
    Instant now = clock.instant();
    Instant expires = expiresInDays == null ? null : now.plus(Duration.ofDays(expiresInDays));
    jdbc.sql(
            "INSERT INTO api_keys (id, tenant_id, name, scopes, secret_hash, created_by, created_at, expires_at)"
                + " VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .params(
            id,
            tenant,
            name,
            String.join(" ", scopes),
            encoder.encode(secret),
            actor,
            Timestamp.from(now),
            expires == null ? null : Timestamp.from(expires))
        .update();
    return new Created(
        new ApiKey(id, tenant, name, scopes, now, expires, null, null), PREFIX + id + "_" + secret);
  }

  @Transactional(readOnly = true)
  public List<ApiKey> list(UUID actor, UUID tenant) {
    authorize(MemberAction.API_KEY_READ, actor, tenant);
    return jdbc.sql("SELECT * FROM api_keys WHERE tenant_id = ? ORDER BY created_at DESC")
        .param(tenant)
        .query((rs, i) -> map(rs))
        .list();
  }

  @Transactional
  public void revoke(UUID actor, UUID tenant, String id) {
    authorize(MemberAction.API_KEY_REVOKE, actor, tenant);
    int n =
        jdbc.sql(
                "UPDATE api_keys SET revoked_at = coalesce(revoked_at, ?) WHERE id = ? AND tenant_id = ?")
            .params(Timestamp.from(clock.instant()), id, tenant)
            .update();
    if (n == 0) {
      throw new ResponseStatusException(
          HttpStatus.NOT_FOUND); // chave de outro tenant = inexistente
    }
  }

  /** Chave válida (formato, existe, não revogada nem expirada, segredo confere) ou vazio. */
  @Transactional
  public Optional<ApiKey> verify(String raw) {
    var m = raw == null ? null : FORMAT.matcher(raw);
    if (m == null || !m.matches()) {
      return Optional.empty(); // rejeita sem tocar no banco nem gastar Argon2 (D-03)
    }
    var row =
        jdbc.sql("SELECT * FROM api_keys WHERE id = ?")
            .param(m.group(1))
            .query((rs, i) -> new Object[] {map(rs), rs.getString("secret_hash")})
            .optional();
    if (row.isEmpty()) {
      return Optional.empty();
    }
    ApiKey key = (ApiKey) row.get()[0];
    Instant now = clock.instant();
    if (key.revokedAt() != null || (key.expiresAt() != null && !key.expiresAt().isAfter(now))) {
      return Optional.empty();
    }
    if (!encoder.matches(m.group(2), (String) row.get()[1])) {
      return Optional.empty();
    }
    // atualiza no máximo uma vez por minuto: o exchange acontece a cada expiração do cache do
    // gateway
    jdbc.sql(
            "UPDATE api_keys SET last_used_at = ? WHERE id = ? AND (last_used_at IS NULL OR last_used_at < ?)")
        .params(Timestamp.from(now), key.id(), Timestamp.from(now.minusSeconds(60)))
        .update();
    return Optional.of(key);
  }

  private void authorize(MemberAction action, UUID actor, UUID tenant) {
    MembershipService.require(action, new Change(members.role(actor, tenant), null, null, 0));
  }

  private String token(int bytes) {
    byte[] b = new byte[bytes];
    random.nextBytes(b);
    return Base32.encode(b).toLowerCase(Locale.ROOT);
  }

  private static ApiKey map(java.sql.ResultSet rs) throws java.sql.SQLException {
    return new ApiKey(
        rs.getString("id"),
        rs.getObject("tenant_id", UUID.class),
        rs.getString("name"),
        Arrays.asList(rs.getString("scopes").split(" ")),
        rs.getTimestamp("created_at").toInstant(),
        instant(rs.getTimestamp("expires_at")),
        instant(rs.getTimestamp("revoked_at")),
        instant(rs.getTimestamp("last_used_at")));
  }

  private static Instant instant(Timestamp t) {
    return t == null ? null : t.toInstant();
  }
}
