package dev.tenanthub.core.task;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.UUID;
import org.hibernate.annotations.TenantId;

@Entity
@Table(name = "tasks")
public class Task {

  public enum Status {
    OPEN,
    IN_PROGRESS,
    DONE
  }

  @Id private UUID id;

  /** Preenchido pelo Hibernate a partir do TenantContext e usado no filtro de toda consulta. */
  @TenantId
  @Column(name = "tenant_id", nullable = false, updatable = false)
  private UUID tenantId;

  @Column(name = "project_id", nullable = false, updatable = false)
  private UUID projectId;

  private String title;
  private String description;

  @Enumerated(EnumType.STRING)
  private Status status;

  @Column(name = "created_by", updatable = false)
  private String createdBy;

  @Column(name = "created_at", updatable = false)
  private Instant createdAt;

  @Version private Long version;

  protected Task() {}

  public Task(UUID projectId, String title, String description, String createdBy, Instant now) {
    this.id = UUID.randomUUID();
    this.projectId = projectId;
    this.title = title;
    this.description = description;
    this.status = Status.OPEN;
    this.createdBy = createdBy;
    this.createdAt = now;
  }

  void update(String title, String description, Status status) {
    this.title = title;
    this.description = description;
    this.status = status;
  }

  public UUID getId() {
    return id;
  }

  public UUID getTenantId() {
    return tenantId;
  }

  public UUID getProjectId() {
    return projectId;
  }

  public String getTitle() {
    return title;
  }

  public String getDescription() {
    return description;
  }

  public Status getStatus() {
    return status;
  }

  public String getCreatedBy() {
    return createdBy;
  }

  public Instant getCreatedAt() {
    return createdAt;
  }
}
