package dev.tenanthub.auth.members;

import dev.tenanthub.auth.members.MembershipPolicies.Change;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Mudanças de pertencimento. Toda escrita trava antes as linhas OWNER do tenant ({@code FOR
 * UPDATE}): duas demoções simultâneas não deixam o tenant sem dono, porque a segunda espera e
 * reavalia. O papel de quem age é lido do banco dentro da mesma transação, nunca do token
 * (R-RES-07).
 */
@Service
public class MembershipService {

  public record Member(UUID userId, String email, TenantRole role) {}

  private final JdbcClient jdbc;

  public MembershipService(JdbcClient jdbc) {
    this.jdbc = jdbc;
  }

  @Transactional(readOnly = true)
  public List<Member> list(UUID actor, UUID tenant) {
    require(MemberAction.MEMBER_READ, new Change(role(actor, tenant), null, null, 0));
    return jdbc.sql(
            """
            SELECT u.id AS user_id, u.email, m.role FROM memberships m JOIN users u ON u.id = m.user_id
             WHERE m.tenant_id = ? ORDER BY u.email
            """)
        .param(tenant)
        .query(Member.class)
        .list();
  }

  @Transactional
  public Member add(UUID actor, UUID tenant, String email, TenantRole newRole) {
    int owners = lockOwners(tenant);
    require(MemberAction.MEMBER_ADD, new Change(role(actor, tenant), null, newRole, owners));
    UUID user =
        jdbc.sql("SELECT id FROM users WHERE lower(email) = lower(?) AND enabled")
            .param(email)
            .query(UUID.class)
            .optional()
            .orElseThrow(
                () ->
                    new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "user not found"));
    int inserted =
        jdbc.sql(
                "INSERT INTO memberships (user_id, tenant_id, role) VALUES (?, ?, ?) ON CONFLICT DO NOTHING")
            .params(user, tenant, newRole.name())
            .update();
    if (inserted == 0) {
      throw new ResponseStatusException(HttpStatus.CONFLICT, "already a member");
    }
    return new Member(user, email, newRole);
  }

  @Transactional
  public void changeRole(UUID actor, UUID tenant, UUID user, TenantRole newRole) {
    int owners = lockOwners(tenant);
    TenantRole actorRole = role(actor, tenant);
    TenantRole target = targetRole(user, tenant);
    require(MemberAction.MEMBER_UPDATE_ROLE, new Change(actorRole, target, newRole, owners));
    jdbc.sql("UPDATE memberships SET role = ? WHERE user_id = ? AND tenant_id = ?")
        .params(newRole.name(), user, tenant)
        .update();
  }

  @Transactional
  public void remove(UUID actor, UUID tenant, UUID user) {
    int owners = lockOwners(tenant);
    TenantRole actorRole = role(actor, tenant);
    TenantRole target = targetRole(user, tenant);
    require(MemberAction.MEMBER_REMOVE, new Change(actorRole, target, null, owners));
    jdbc.sql("DELETE FROM memberships WHERE user_id = ? AND tenant_id = ?")
        .params(user, tenant)
        .update();
  }

  private int lockOwners(UUID tenant) {
    return jdbc.sql(
            "SELECT user_id FROM memberships WHERE tenant_id = ? AND role = 'OWNER' FOR UPDATE")
        .param(tenant)
        .query(UUID.class)
        .list()
        .size();
  }

  /** {@code null} se quem age não pertence ao tenant: o motor nega por falta de papel. */
  private TenantRole role(UUID user, UUID tenant) {
    return jdbc.sql("SELECT role FROM memberships WHERE user_id = ? AND tenant_id = ?")
        .params(user, tenant)
        .query(String.class)
        .optional()
        .map(TenantRole::valueOf)
        .orElse(null);
  }

  /** Alvo de outro tenant responde igual a alvo inexistente (I-04). */
  private TenantRole targetRole(UUID user, UUID tenant) {
    TenantRole role = role(user, tenant);
    if (role == null) {
      throw new ResponseStatusException(HttpStatus.NOT_FOUND);
    }
    return role;
  }

  private static void require(MemberAction action, Change change) {
    var decision = MembershipPolicies.decide(action, change);
    if (!decision.permitted()) {
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, decision.reason());
    }
  }
}
