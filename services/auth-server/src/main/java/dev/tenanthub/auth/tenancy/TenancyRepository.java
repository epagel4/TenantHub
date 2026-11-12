package dev.tenanthub.auth.tenancy;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class TenancyRepository {

  public record Tenant(UUID id, String slug, String plan) {}

  public record Membership(UUID userId, UUID tenantId, String plan, String role) {}

  private static final String MEMBERSHIP_SQL =
      """
      SELECT u.id AS user_id, t.id AS tenant_id, t.plan, m.role
        FROM users u
        JOIN memberships m ON m.user_id = u.id
        JOIN tenants t ON t.id = m.tenant_id
       WHERE lower(u.email) = lower(:email) AND u.enabled
      """;

  private final JdbcClient jdbc;

  public TenancyRepository(JdbcClient jdbc) {
    this.jdbc = jdbc;
  }

  public Optional<Tenant> findTenant(UUID id) {
    return jdbc.sql("SELECT id, slug, plan FROM tenants WHERE id = ?")
        .param(id)
        .query(Tenant.class)
        .optional();
  }

  /**
   * Pertencimento do usuário ao tenant pedido. Sem {@code tenantSlug}, só resolve se o usuário
   * pertence a exatamente um tenant. Tenant inexistente e "não membro" dão o mesmo vazio (I-04).
   */
  public Optional<Membership> resolveMembership(String email, String tenantSlug) {
    List<Membership> found =
        tenantSlug == null
            ? jdbc.sql(MEMBERSHIP_SQL).param("email", email).query(Membership.class).list()
            : jdbc.sql(MEMBERSHIP_SQL + " AND t.slug = :slug")
                .param("email", email)
                .param("slug", tenantSlug)
                .query(Membership.class)
                .list();
    return found.size() == 1 ? Optional.of(found.getFirst()) : Optional.empty();
  }
}
