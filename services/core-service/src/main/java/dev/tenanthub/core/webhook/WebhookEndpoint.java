package dev.tenanthub.core.webhook;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import org.hibernate.annotations.TenantId;

@Entity
@Table(name = "webhook_endpoints")
public class WebhookEndpoint {

  @Id private UUID id;

  @TenantId
  @Column(name = "tenant_id", nullable = false, updatable = false)
  private UUID tenantId;

  private String url;
  private String events;

  @Column(name = "secret_enc", updatable = false)
  private byte[] secretEnc;

  private boolean active;

  @Column(name = "consecutive_failures")
  private int consecutiveFailures;

  @Column(name = "created_by", updatable = false)
  private String createdBy;

  @Column(name = "created_at", updatable = false)
  private Instant createdAt;

  @Version private Long version;

  protected WebhookEndpoint() {}

  public WebhookEndpoint(
      UUID id, String url, List<String> events, byte[] secretEnc, String createdBy, Instant now) {
    this.id = id;
    this.url = url;
    this.events = String.join(" ", events);
    this.secretEnc = secretEnc;
    this.active = true;
    this.createdBy = createdBy;
    this.createdAt = now;
  }

  void deliveryExhausted(int disableAfter) {
    if (++consecutiveFailures >= disableAfter) {
      active = false;
    }
  }

  void deliverySucceeded() {
    consecutiveFailures = 0;
  }

  public boolean subscribes(String event) {
    return active && events().contains(event);
  }

  public UUID getId() {
    return id;
  }

  public String getUrl() {
    return url;
  }

  public List<String> events() {
    return Arrays.asList(events.split(" "));
  }

  byte[] getSecretEnc() {
    return secretEnc;
  }

  public boolean isActive() {
    return active;
  }

  public int getConsecutiveFailures() {
    return consecutiveFailures;
  }

  public Instant getCreatedAt() {
    return createdAt;
  }
}
