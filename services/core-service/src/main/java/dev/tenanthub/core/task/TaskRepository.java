package dev.tenanthub.core.task;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

public interface TaskRepository extends JpaRepository<Task, UUID> {

  Page<Task> findByTenantIdAndProjectId(UUID tenantId, UUID projectId, Pageable pageable);

  Optional<Task> findByIdAndTenantId(UUID id, UUID tenantId);

  boolean existsByIdAndTenantId(UUID id, UUID tenantId);
}
