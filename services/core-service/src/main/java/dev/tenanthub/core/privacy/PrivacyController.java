package dev.tenanthub.core.privacy;

import dev.tenanthub.core.security.AccessPolicies;
import dev.tenanthub.core.security.Action;
import dev.tenanthub.core.security.TenantPrincipal;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

/**
 * Direitos do titular (LGPD art. 18) no escopo do tenant do token. Os dados de identidade (e-mail,
 * pertencimentos, eventos de login) ficam no auth-server: {@code GET/DELETE /api/account}.
 *
 * <p>Anonimização: o texto dos comentários do titular é substituído, e IP e user agent da trilha de
 * auditoria são apagados. A trilha em si continua íntegra: ela referencia só o UUID do titular, que
 * deixa de ser associável a uma pessoa quando o auth-server apaga a identidade.
 */
@RestController
class PrivacyController {

  static final String REDACTED = "[conteúdo removido a pedido do titular]";

  private final JdbcTemplate jdbc;
  private final AccessPolicies policies;
  private final Clock clock;

  PrivacyController(JdbcTemplate jdbc, AccessPolicies policies, Clock clock) {
    this.jdbc = jdbc;
    this.policies = policies;
    this.clock = clock;
  }

  @GetMapping("/api/privacy/me/export")
  @PreAuthorize("hasAuthority('PRIVACY_EXPORT')")
  @Transactional(readOnly = true)
  Map<String, Object> export(@AuthenticationPrincipal TenantPrincipal p) {
    String me = p.subject();
    var out = new LinkedHashMap<String, Object>();
    out.put("subject", me);
    out.put("tenantId", p.tenantId());
    out.put("exportedAt", clock.instant());
    out.put(
        "projectsCreated",
        jdbc.queryForList(
            "SELECT id, name, description, created_at FROM projects WHERE created_by = ?", me));
    out.put(
        "tasksCreated",
        jdbc.queryForList(
            "SELECT id, project_id, title, description, status, created_at FROM tasks WHERE created_by = ?",
            me));
    out.put(
        "comments",
        jdbc.queryForList(
            "SELECT id, task_id, body, created_at, edited_at FROM comments WHERE author_id = ?",
            me));
    out.put(
        "attachmentsUploaded",
        jdbc.queryForList(
            "SELECT id, task_id, filename, content_type, size_bytes, created_at FROM attachments WHERE uploaded_by = ?",
            me));
    out.put(
        "auditTrail",
        jdbc.queryForList(
            "SELECT e.occurred_at, e.action, e.resource_id, e.outcome, c.ip, c.user_agent FROM audit_events e"
                + " LEFT JOIN audit_event_context c ON c.event_id = e.id WHERE e.actor_id = ? ORDER BY e.id",
            me));
    return out;
  }

  @DeleteMapping("/api/privacy/members/{subject}")
  @PreAuthorize("hasAuthority('PRIVACY_ERASE')")
  @Transactional
  Map<String, Integer> erase(
      @AuthenticationPrincipal TenantPrincipal p, @PathVariable String subject) {
    // ABAC: o próprio titular, ou o OWNER atendendo um pedido (E-06)
    policies.require(p, Action.PRIVACY_ERASE, subject, clock.instant());
    int comments =
        jdbc.update(
            "UPDATE comments SET body = ?, edited_at = now(), version = version + 1 WHERE author_id = ? AND body <> ?",
            REDACTED,
            subject,
            REDACTED);
    int contexts =
        jdbc.update(
            "DELETE FROM audit_event_context c USING audit_events e WHERE c.event_id = e.id AND e.actor_id = ?",
            subject);
    return Map.of("commentsRedacted", comments, "auditContextsErased", contexts);
  }
}
