package dev.tenanthub.core.comment;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.UUID;
import org.hibernate.annotations.TenantId;

/** Edição e exclusão de comentário entram na Fase 5 junto com a regra ABAC (autor, 24 h). */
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

  @Version private Long version;

  protected Comment() {}

  public Comment(UUID taskId, String authorId, String body, Instant now) {
    this.id = UUID.randomUUID();
    this.taskId = taskId;
    this.authorId = authorId;
    this.body = body;
    this.createdAt = now;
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
}
