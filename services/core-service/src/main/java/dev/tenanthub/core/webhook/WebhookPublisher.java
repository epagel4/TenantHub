package dev.tenanthub.core.webhook;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Outbox de webhooks: a entrega é gravada na MESMA transação do fato de negócio. Se a transação
 * falha, nenhum webhook sai; se commita, o despachante entrega (pelo menos uma vez).
 */
@Component
public class WebhookPublisher {

  public static final Set<String> EVENTS =
      Set.of("project.created", "task.created", "comment.created");

  private final WebhookEndpointRepository endpoints;
  private final WebhookDeliveryRepository deliveries;
  private final ObjectMapper json;
  private final Clock clock;

  WebhookPublisher(
      WebhookEndpointRepository endpoints,
      WebhookDeliveryRepository deliveries,
      ObjectMapper json,
      Clock clock) {
    this.endpoints = endpoints;
    this.deliveries = deliveries;
    this.json = json;
    this.clock = clock;
  }

  @Transactional(propagation = Propagation.MANDATORY)
  public void publish(String type, Map<String, Object> data) {
    Instant now = clock.instant();
    var event = new LinkedHashMap<String, Object>();
    event.put("id", UUID.randomUUID().toString());
    event.put("type", type);
    event.put("occurredAt", now.toString());
    event.put("data", data);
    String payload;
    try {
      payload = json.writeValueAsString(event);
    } catch (JsonProcessingException e) {
      throw new IllegalStateException(e);
    }
    // filtro @TenantId + RLS: só endpoints do tenant atual
    for (WebhookEndpoint e : endpoints.findByActiveTrue()) {
      if (e.subscribes(type)) {
        deliveries.save(new WebhookDelivery(e.getId(), type, payload, now));
      }
    }
  }
}
