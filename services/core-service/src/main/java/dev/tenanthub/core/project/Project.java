package dev.tenanthub.core.project;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.UUID;
import org.hibernate.annotations.TenantId;

@Entity
@Table(name = "projects")
public class Project {

  @Id private UUID id;

  /** Preenchido pelo Hibernate a partir do TenantContext e usado no filtro de toda consulta. */
  @TenantId
  @Column(name = "tenant_id", nullable = false, updatable = false)
  private UUID tenantId;

  private String name;
  private String description;

  @Column(name = "created_by", updatable = false)
  private String createdBy;

  @Column(name = "created_at", updatable = false)
  private Instant createdAt;

  @Column(name = "last_activity_at")
  private Instant lastActivityAt;

  @Version private Long version;

  protected Project() {}

  public Project(String name, String description, String createdBy, Instant now) {
    this.id = UUID.randomUUID();
    this.name = name;
    this.description = description;
    this.createdBy = createdBy;
    this.createdAt = now;
  }

  void update(String name, String description) {
    this.name = name;
    this.description = description;
  }

  public UUID getId() {
    return id;
  }

  public UUID getTenantId() {
    return tenantId;
  }

  public String getName() {
    return name;
  }

  public String getDescription() {
    return description;
  }

  public String getCreatedBy() {
    return createdBy;
  }

  public Instant getCreatedAt() {
    return createdAt;
  }

  public Instant getLastActivityAt() {
    return lastActivityAt;
  }
}
