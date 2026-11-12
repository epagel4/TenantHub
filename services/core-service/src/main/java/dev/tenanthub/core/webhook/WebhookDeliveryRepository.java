package dev.tenanthub.core.webhook;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface WebhookDeliveryRepository extends JpaRepository<WebhookDelivery, UUID> {
  List<WebhookDelivery> findTop50ByEndpointIdOrderByCreatedAtDesc(UUID endpointId);
}
