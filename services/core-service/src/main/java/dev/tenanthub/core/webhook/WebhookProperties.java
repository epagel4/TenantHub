package dev.tenanthub.core.webhook;

import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("tenanthub.webhooks")
public record WebhookProperties(
    boolean allowHttp,
    List<String> allowedPrivateAddresses,
    boolean dispatchEnabled,
    Duration pollInterval,
    Duration retryBase,
    int maxAttempts,
    int disableAfterFailedDeliveries,
    Duration connectTimeout,
    Duration responseTimeout) {

  public WebhookProperties {
    allowedPrivateAddresses =
        allowedPrivateAddresses == null
            ? List.of()
            : allowedPrivateAddresses.stream().filter(s -> !s.isBlank()).toList();
  }
}
