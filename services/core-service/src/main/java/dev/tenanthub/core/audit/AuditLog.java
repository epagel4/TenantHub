package dev.tenanthub.core.audit;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Trilha de auditoria append-only com cadeia de hash por tenant (R-01, T-03). Inserções do mesmo
 * tenant são serializadas por advisory lock, então a cadeia não bifurca sob concorrência.
 */
@Component
public class AuditLog {

  public static final String GENESIS = "0".repeat(64);

  public record Entry(
      UUID tenantId,
      Instant occurredAt,
      String actorType,
      String actorId,
      String action,
      String resourceId,
      String outcome,
      int status,
      String requestId,
      String detail) {

    /** Representação canônica que entra no hash. Mudar isto invalida cadeias antigas. */
    String canonical() {
      return String.join(
          "|",
          tenantId.toString(),
          occurredAt.toString(),
          actorType,
          actorId,
          action,
          nz(resourceId),
          outcome,
          Integer.toString(status),
          nz(requestId),
          nz(detail));
    }

    private static String nz(String s) {
      return s == null ? "" : s;
    }
  }

  public record Verification(boolean valid, long checked, Long brokenAt) {}

  private final JdbcTemplate jdbc;

  public AuditLog(JdbcTemplate jdbc) {
    this.jdbc = jdbc;
  }

  /**
   * Transação própria: o evento é gravado mesmo quando a operação auditada falhou ou foi negada.
   */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public long append(Entry e, String ip, String userAgent) {
    var entry = withMicros(e);
    jdbc.queryForObject(
        "SELECT pg_advisory_xact_lock(hashtext('audit:' || ?))",
        Object.class,
        entry.tenantId().toString());
    String prev =
        jdbc
            .query(
                "SELECT hash FROM audit_events WHERE tenant_id = ? ORDER BY id DESC LIMIT 1",
                (rs, i) -> rs.getString(1),
                entry.tenantId())
            .stream()
            .findFirst()
            .orElse(GENESIS);
    String hash = hash(prev, entry);
    var key = new GeneratedKeyHolder();
    jdbc.update(
        c -> {
          var ps =
              c.prepareStatement(
                  "INSERT INTO audit_events (tenant_id, occurred_at, actor_type, actor_id, action, resource_id,"
                      + " outcome, status, request_id, detail, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                  new String[] {"id"});
          ps.setObject(1, entry.tenantId());
          ps.setTimestamp(2, Timestamp.from(entry.occurredAt()));
          ps.setString(3, entry.actorType());
          ps.setString(4, entry.actorId());
          ps.setString(5, entry.action());
          ps.setString(6, entry.resourceId());
          ps.setString(7, entry.outcome());
          ps.setInt(8, entry.status());
          ps.setString(9, entry.requestId());
          ps.setString(10, entry.detail());
          ps.setString(11, prev);
          ps.setString(12, hash);
          return ps;
        },
        key);
    long id = key.getKey().longValue();
    jdbc.update(
        "INSERT INTO audit_event_context (event_id, tenant_id, ip, user_agent) VALUES (?, ?, ?, ?)",
        id,
        entry.tenantId(),
        ip,
        userAgent == null ? null : userAgent.substring(0, Math.min(userAgent.length(), 300)));
    return id;
  }

  /** Recalcula a cadeia do tenant atual (RLS) do início ao fim. */
  @Transactional(readOnly = true)
  public Verification verify() {
    var rows =
        jdbc.query(
            "SELECT id, tenant_id, occurred_at, actor_type, actor_id, action, resource_id, outcome, status,"
                + " request_id, detail, prev_hash, hash FROM audit_events ORDER BY id",
            (rs, i) ->
                new Object[] {
                  rs.getLong(1),
                  new Entry(
                      rs.getObject(2, UUID.class),
                      rs.getTimestamp(3).toInstant(),
                      rs.getString(4),
                      rs.getString(5),
                      rs.getString(6),
                      rs.getString(7),
                      rs.getString(8),
                      rs.getInt(9),
                      rs.getString(10),
                      rs.getString(11)),
                  rs.getString(12),
                  rs.getString(13)
                });
    String expectedPrev = GENESIS;
    for (Object[] r : rows) {
      String prev = (String) r[2];
      String hash = (String) r[3];
      if (!same(prev, expectedPrev) || !same(hash, hash(prev, (Entry) r[1]))) {
        return new Verification(false, rows.size(), (Long) r[0]);
      }
      expectedPrev = hash;
    }
    return new Verification(true, rows.size(), null);
  }

  private static boolean same(String a, String b) {
    return MessageDigest.isEqual(
        a.getBytes(StandardCharsets.US_ASCII), b.getBytes(StandardCharsets.US_ASCII));
  }

  static String hash(String prev, Entry e) {
    try {
      byte[] d =
          MessageDigest.getInstance("SHA-256")
              .digest((prev + "\n" + e.canonical()).getBytes(StandardCharsets.UTF_8));
      return HexFormat.of().formatHex(d);
    } catch (NoSuchAlgorithmException ex) {
      throw new IllegalStateException(ex);
    }
  }

  /** O Postgres guarda microssegundos: truncar antes de hashear mantém a verificação estável. */
  private static Entry withMicros(Entry e) {
    return new Entry(
        e.tenantId(),
        e.occurredAt().truncatedTo(ChronoUnit.MICROS),
        e.actorType(),
        e.actorId(),
        e.action(),
        e.resourceId(),
        e.outcome(),
        e.status(),
        e.requestId(),
        e.detail());
  }
}
