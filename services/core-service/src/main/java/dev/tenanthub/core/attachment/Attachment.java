package dev.tenanthub.core.attachment;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.UUID;
import org.hibernate.annotations.TenantId;

@Entity
@Table(name = "attachments")
public class Attachment {

  @Id private UUID id;

  @TenantId
  @Column(name = "tenant_id", nullable = false, updatable = false)
  private UUID tenantId;

  @Column(name = "task_id", nullable = false, updatable = false)
  private UUID taskId;

  private String filename;

  @Column(name = "content_type")
  private String contentType;

  @Column(name = "size_bytes")
  private long sizeBytes;

  @Column(name = "object_key", updatable = false)
  private String objectKey;

  @Column(name = "uploaded_by", updatable = false)
  private String uploadedBy;

  @Column(name = "created_at", updatable = false)
  private Instant createdAt;

  @Version private Long version;

  protected Attachment() {}

  /**
   * A chave do objeto é sempre {@code <tenant>/<id>}: o cliente nunca escolhe onde grava (T-05).
   */
  public Attachment(
      UUID tenantId,
      UUID taskId,
      String filename,
      String contentType,
      long sizeBytes,
      String uploadedBy,
      Instant now) {
    this.id = UUID.randomUUID();
    this.taskId = taskId;
    this.filename = filename;
    this.contentType = contentType;
    this.sizeBytes = sizeBytes;
    this.objectKey = tenantId + "/" + id;
    this.uploadedBy = uploadedBy;
    this.createdAt = now;
  }

  public UUID getId() {
    return id;
  }

  public UUID getTaskId() {
    return taskId;
  }

  public String getFilename() {
    return filename;
  }

  public String getContentType() {
    return contentType;
  }

  public long getSizeBytes() {
    return sizeBytes;
  }

  public String getObjectKey() {
    return objectKey;
  }

  public String getUploadedBy() {
    return uploadedBy;
  }

  public Instant getCreatedAt() {
    return createdAt;
  }
}
