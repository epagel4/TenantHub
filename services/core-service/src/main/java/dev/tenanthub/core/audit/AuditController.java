package dev.tenanthub.core.audit;

import java.time.Instant;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Trilha de auditoria do tenant para ADMIN/OWNER. RLS garante que só aparecem eventos do tenant.
 */
@RestController
class AuditController {

  record AuditView(
      long id,
      Instant occurredAt,
      String actorType,
      String actorId,
      String action,
      String resourceId,
      String outcome,
      int status,
      String requestId,
      String detail,
      String ip,
      String userAgent,
      String hash) {}

  private final JdbcTemplate jdbc;
  private final AuditLog audit;

  AuditController(JdbcTemplate jdbc, AuditLog audit) {
    this.jdbc = jdbc;
    this.audit = audit;
  }

  @GetMapping("/api/audit-events")
  @PreAuthorize("hasAuthority('AUDIT_READ')")
  List<AuditView> list(
      @RequestParam(required = false) String actor,
      @RequestParam(required = false) String action,
      @RequestParam(required = false) Long before,
      @RequestParam(defaultValue = "50") int size) {
    return jdbc.query(
        """
        SELECT e.id, e.occurred_at, e.actor_type, e.actor_id, e.action, e.resource_id, e.outcome, e.status,
               e.request_id, e.detail, c.ip, c.user_agent, e.hash
          FROM audit_events e LEFT JOIN audit_event_context c ON c.event_id = e.id
         WHERE (?::text IS NULL OR e.actor_id = ?) AND (?::text IS NULL OR e.action LIKE ? || '%')
           AND (?::bigint IS NULL OR e.id < ?)
         ORDER BY e.id DESC LIMIT ?
        """,
        (rs, i) ->
            new AuditView(
                rs.getLong(1),
                rs.getTimestamp(2).toInstant(),
                rs.getString(3),
                rs.getString(4),
                rs.getString(5),
                rs.getString(6),
                rs.getString(7),
                rs.getInt(8),
                rs.getString(9),
                rs.getString(10),
                rs.getString(11),
                rs.getString(12),
                rs.getString(13)),
        actor,
        actor,
        action,
        action,
        before,
        before,
        Math.min(Math.max(size, 1), 200));
  }

  @GetMapping("/api/audit-events/verification")
  @PreAuthorize("hasAuthority('AUDIT_READ')")
  AuditLog.Verification verify() {
    return audit.verify();
  }
}
