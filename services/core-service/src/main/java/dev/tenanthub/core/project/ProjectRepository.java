package dev.tenanthub.core.project;

import java.time.Instant;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

/**
 * Sem tenant nas assinaturas: o filtro do Hibernate (@TenantId) e o RLS restringem toda consulta.
 */
public interface ProjectRepository extends JpaRepository<Project, UUID> {

  @Modifying
  @Query(
      "update Project p set p.lastActivityAt = :at"
          + " where p.id = :id and (p.lastActivityAt is null or p.lastActivityAt < :at)")
  int touch(UUID id, Instant at);
}
