package dev.tenanthub.core.webhook;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.hibernate.annotations.TenantId;

@Entity
@Table(name = "webhook_deliveries")
public class WebhookDelivery {

  public enum Status {
    PENDING,
    DELIVERED,
    FAILED
  }

  @Id private UUID id;

  @TenantId
  @Column(name = "tenant_id", nullable = false, updatable = false)
  private UUID tenantId;

  @Column(name = "endpoint_id", updatable = false)
  private UUID endpointId;

  @Column(name = "event_type", updatable = false)
  private String eventType;

  @Column(updatable = false)
  private String payload;

  @Enumerated(EnumType.STRING)
  private Status status;

  private int attempts;

  @Column(name = "next_attempt_at")
  private Instant nextAttemptAt;

  @Column(name = "last_status")
  private Integer lastStatus;

  @Column(name = "last_error")
  private String lastError;

  @Column(name = "created_at", updatable = false)
  private Instant createdAt;

  @Column(name = "delivered_at")
  private Instant deliveredAt;

  @Version private Long version;

  protected WebhookDelivery() {}

  WebhookDelivery(UUID endpointId, String eventType, String payload, Instant now) {
    this.id = UUID.randomUUID();
    this.endpointId = endpointId;
    this.eventType = eventType;
    this.payload = payload;
    this.status = Status.PENDING;
    this.nextAttemptAt = now;
    this.createdAt = now;
  }

  void delivered(int httpStatus, Instant now) {
    attempts++;
    status = Status.DELIVERED;
    lastStatus = httpStatus;
    lastError = null;
    deliveredAt = now;
  }

  /**
   * Backoff exponencial com jitter de ±20%: base, 2×base, 4×base... até 1 h; depois de maxAttempts,
   * FAILED.
   */
  boolean failed(
      Integer httpStatus,
      String error,
      Instant now,
      Duration base,
      int maxAttempts,
      double jitter) {
    attempts++;
    lastStatus = httpStatus;
    lastError = error == null ? null : error.substring(0, Math.min(error.length(), 300));
    if (attempts >= maxAttempts) {
      status = Status.FAILED;
      return true;
    }
    long delay =
        Math.min(base.toMillis() << Math.min(attempts - 1, 20), Duration.ofHours(1).toMillis());
    nextAttemptAt = now.plusMillis((long) (delay * (0.8 + 0.4 * jitter)));
    return false;
  }

  public UUID getId() {
    return id;
  }

  public UUID getEndpointId() {
    return endpointId;
  }

  public String getEventType() {
    return eventType;
  }

  public String getPayload() {
    return payload;
  }

  public Status getStatus() {
    return status;
  }

  public int getAttempts() {
    return attempts;
  }

  public Integer getLastStatus() {
    return lastStatus;
  }

  public String getLastError() {
    return lastError;
  }

  public Instant getCreatedAt() {
    return createdAt;
  }

  public Instant getNextAttemptAt() {
    return nextAttemptAt;
  }
}
