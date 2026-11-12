package dev.tenanthub.core.comment;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.UUID;
import org.hibernate.annotations.TenantId;

@Entity
@Table(name = "comments")
public class Comment {

  @Id private UUID id;

  /** Preenchido pelo Hibernate a partir do TenantContext e usado no filtro de toda consulta. */
  @TenantId
  @Column(name = "tenant_id", nullable = false, updatable = false)
  private UUID tenantId;

  @Column(name = "task_id", nullable = false, updatable = false)
  private UUID taskId;

  @Column(name = "author_id", nullable = false, updatable = false)
  private String authorId;

  private String body;

  @Column(name = "created_at", updatable = false)
  private Instant createdAt;

  @Column(name = "edited_at")
  private Instant editedAt;

  @Version private Long version;

  protected Comment() {}

  public Comment(UUID taskId, String authorId, String body, Instant now) {
    this.id = UUID.randomUUID();
    this.taskId = taskId;
    this.authorId = authorId;
    this.body = body;
    this.createdAt = now;
  }

  void edit(String body, Instant now) {
    this.body = body;
    this.editedAt = now;
  }

  public UUID getId() {
    return id;
  }

  public UUID getTaskId() {
    return taskId;
  }

  public String getAuthorId() {
    return authorId;
  }

  public String getBody() {
    return body;
  }

  public Instant getCreatedAt() {
    return createdAt;
  }

  public Instant getEditedAt() {
    return editedAt;
  }
}
