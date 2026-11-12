package dev.tenanthub.core.project;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "projects")
public class Project {

  @Id private UUID id;

  @Column(name = "tenant_id", nullable = false, updatable = false)
  private UUID tenantId;

  private String name;
  private String description;

  @Column(name = "created_by", updatable = false)
  private String createdBy;

  @Column(name = "created_at", updatable = false)
  private Instant createdAt;

  @Version private Long version;

  protected Project() {}

  public Project(UUID tenantId, String name, String description, String createdBy, Instant now) {
    this.id = UUID.randomUUID();
    this.tenantId = tenantId;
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
}
