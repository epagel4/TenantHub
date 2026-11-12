package dev.tenanthub.core.webhook;

import dev.tenanthub.core.security.TenantPrincipal;
import dev.tenanthub.core.web.NotFoundException;
import dev.tenanthub.crypto.Aead;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
class WebhookController {

  record NewWebhook(
      @NotBlank @Size(max = 2048) String url,
      @NotEmpty @Size(max = 3) List<@NotBlank String> events) {}

  record WebhookView(
      UUID id,
      String url,
      List<String> events,
      boolean active,
      int consecutiveFailures,
      Instant createdAt) {
    static WebhookView of(WebhookEndpoint e) {
      return new WebhookView(
          e.getId(),
          e.getUrl(),
          e.events(),
          e.isActive(),
          e.getConsecutiveFailures(),
          e.getCreatedAt());
    }
  }

  /** O segredo de assinatura aparece só aqui. */
  record CreatedWebhook(WebhookView webhook, String secret) {}

  record DeliveryView(
      UUID id,
      String eventType,
      WebhookDelivery.Status status,
      int attempts,
      Integer lastStatus,
      String lastError,
      Instant createdAt) {
    static DeliveryView of(WebhookDelivery d) {
      return new DeliveryView(
          d.getId(),
          d.getEventType(),
          d.getStatus(),
          d.getAttempts(),
          d.getLastStatus(),
          d.getLastError(),
          d.getCreatedAt());
    }
  }

  private final WebhookEndpointRepository endpoints;
  private final WebhookDeliveryRepository deliveries;
  private final SsrfGuard guard;
  private final Aead aead;
  private final Clock clock;
  private final SecureRandom random = new SecureRandom();

  WebhookController(
      WebhookEndpointRepository endpoints,
      WebhookDeliveryRepository deliveries,
      SsrfGuard guard,
      Aead aead,
      Clock clock) {
    this.endpoints = endpoints;
    this.deliveries = deliveries;
    this.guard = guard;
    this.aead = aead;
    this.clock = clock;
  }

  @PostMapping("/api/webhooks")
  @ResponseStatus(HttpStatus.CREATED)
  @PreAuthorize("hasAuthority('WEBHOOK_MANAGE')")
  CreatedWebhook create(
      @AuthenticationPrincipal TenantPrincipal p, @Valid @RequestBody NewWebhook in) {
    if (!WebhookPublisher.EVENTS.containsAll(in.events())) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "eventos disponíveis: " + WebhookPublisher.EVENTS);
    }
    try {
      guard.check(in.url());
    } catch (SsrfGuard.BlockedTarget e) {
      throw new ResponseStatusException(
          HttpStatus.BAD_REQUEST, "URL de webhook recusada: " + e.getMessage());
    }
    UUID id = UUID.randomUUID();
    byte[] raw = new byte[32];
    random.nextBytes(raw);
    String secret = "whsec_" + Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    byte[] enc =
        aead.encrypt(
            secret.getBytes(StandardCharsets.UTF_8),
            id.toString().getBytes(StandardCharsets.UTF_8));
    var saved =
        endpoints.save(
            new WebhookEndpoint(id, in.url(), in.events(), enc, p.subject(), clock.instant()));
    return new CreatedWebhook(WebhookView.of(saved), secret);
  }

  @GetMapping("/api/webhooks")
  @PreAuthorize("hasAuthority('WEBHOOK_READ')")
  List<WebhookView> list() {
    return endpoints.findAll().stream().map(WebhookView::of).toList();
  }

  @GetMapping("/api/webhooks/{id}/deliveries")
  @PreAuthorize("hasAuthority('WEBHOOK_READ')")
  List<DeliveryView> deliveries(@PathVariable UUID id) {
    load(id);
    return deliveries.findTop50ByEndpointIdOrderByCreatedAtDesc(id).stream()
        .map(DeliveryView::of)
        .toList();
  }

  @DeleteMapping("/api/webhooks/{id}")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  @PreAuthorize("hasAuthority('WEBHOOK_MANAGE')")
  void delete(@PathVariable UUID id) {
    endpoints.delete(load(id));
  }

  private WebhookEndpoint load(UUID id) {
    return endpoints.findById(id).orElseThrow(NotFoundException::new);
  }

  @Configuration(proxyBeanMethods = false)
  static class Beans {
    @Bean
    SsrfGuard ssrfGuard(
        org.springframework.beans.factory.ObjectProvider<HostResolver> resolver,
        WebhookProperties props) {
      return new SsrfGuard(
          resolver.getIfAvailable(() -> HostResolver.SYSTEM),
          props.allowHttp(),
          props.allowedPrivateAddresses());
    }
  }
}
