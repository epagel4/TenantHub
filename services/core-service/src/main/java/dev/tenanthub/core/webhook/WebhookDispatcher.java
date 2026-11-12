package dev.tenanthub.core.webhook;

import dev.tenanthub.core.tenancy.TenantContext;
import dev.tenanthub.crypto.Aead;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.HexFormat;
import java.util.UUID;
import java.util.concurrent.Executors;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.apache.hc.core5.util.Timeout;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Consumidor da fila de webhooks. Pega entregas vencidas de todos os tenants pela função {@code
 * claim_webhook_deliveries} (o único bypass de RLS, que devolve só id e tenant) e processa cada uma
 * no tenant dela.
 *
 * <p>Assinatura (S-06): {@code X-TenantHub-Signature: v1=hex(HMAC-SHA256(segredo, timestamp + "." +
 * corpo))} com {@code X-TenantHub-Timestamp}. O receptor recusa timestamps fora de ±5 min (replay)
 * e deduplica por {@code X-TenantHub-Delivery}.
 */
@Component
@ConditionalOnProperty(
    name = "tenanthub.webhooks.dispatch-enabled",
    havingValue = "true",
    matchIfMissing = true)
class WebhookDispatcher {

  private static final Logger log = LoggerFactory.getLogger(WebhookDispatcher.class);
  static final int BATCH = 50;

  /** Por destino: um receptor lento ocupa no máximo isto do pool, nunca todos os workers (D-06). */
  static final int CONNECTIONS_PER_ENDPOINT = 4;

  private final JdbcTemplate jdbc;
  private final TransactionTemplate tx;
  private final WebhookEndpointRepository endpoints;
  private final WebhookDeliveryRepository deliveries;
  private final SsrfGuard guard;
  private final Aead aead;
  private final WebhookProperties props;
  private final Clock clock;
  private final CloseableHttpClient http;
  private final java.security.SecureRandom jitter = new java.security.SecureRandom();

  WebhookDispatcher(
      JdbcTemplate jdbc,
      TransactionTemplate tx,
      WebhookEndpointRepository endpoints,
      WebhookDeliveryRepository deliveries,
      SsrfGuard guard,
      Aead aead,
      WebhookProperties props,
      Clock clock) {
    this.jdbc = jdbc;
    this.tx = tx;
    this.endpoints = endpoints;
    this.deliveries = deliveries;
    this.guard = guard;
    this.aead = aead;
    this.props = props;
    this.clock = clock;
    this.http =
        HttpClients.custom()
            .setConnectionManager(
                PoolingHttpClientConnectionManagerBuilder.create()
                    .setDnsResolver(guard) // conecta só no IP que o guard acabou de validar
                    .setMaxConnPerRoute(CONNECTIONS_PER_ENDPOINT)
                    .setMaxConnTotal(BATCH)
                    .setDefaultConnectionConfig(
                        ConnectionConfig.custom()
                            .setConnectTimeout(Timeout.of(props.connectTimeout()))
                            .setSocketTimeout(Timeout.of(props.responseTimeout()))
                            .build())
                    .build())
            .setDefaultRequestConfig(
                RequestConfig.custom()
                    .setResponseTimeout(Timeout.of(props.responseTimeout()))
                    .setConnectionRequestTimeout(Timeout.of(props.responseTimeout()))
                    .build())
            .disableRedirectHandling() // um 302 para 169.254.169.254 não é seguido
            .disableCookieManagement()
            .disableAutomaticRetries()
            .setUserAgent("TenantHub-Webhooks/1")
            .build();
  }

  @Scheduled(fixedDelayString = "${tenanthub.webhooks.poll-interval}")
  void dispatch() {
    var claimed =
        jdbc.query(
            "SELECT delivery_id, tenant_id FROM claim_webhook_deliveries(?, ?::interval)",
            (rs, i) -> new UUID[] {rs.getObject(1, UUID.class), rs.getObject(2, UUID.class)},
            BATCH,
            (props.responseTimeout().plus(props.connectTimeout()).toSeconds() * 2 + 5)
                + " seconds");
    // em paralelo: um destino que não responde não atrasa as entregas dos outros tenants
    try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
      for (UUID[] c : claimed) {
        workers.submit(() -> TenantContext.runAs(c[1], () -> deliver(c[0])));
      }
    }
  }

  void deliver(UUID deliveryId) {
    var delivery = deliveries.findById(deliveryId).orElse(null);
    var endpoint =
        delivery == null ? null : endpoints.findById(delivery.getEndpointId()).orElse(null);
    if (delivery == null
        || endpoint == null
        || delivery.getStatus() != WebhookDelivery.Status.PENDING) {
      return;
    }
    Integer status = null;
    String error = null;
    if (!endpoint.isActive()) {
      error = "endpoint desativado";
    } else {
      try {
        status = post(endpoint, delivery);
      } catch (SsrfGuard.BlockedTarget e) {
        error = "bloqueado: " + e.getMessage(); // DNS mudou depois do cadastro (rebinding)
      } catch (IOException | RuntimeException e) {
        error = e.getClass().getSimpleName() + ": " + e.getMessage();
      }
    }
    Integer finalStatus = status;
    String finalError = error;
    tx.executeWithoutResult(
        s -> {
          var d = deliveries.findById(deliveryId).orElseThrow();
          var e = endpoints.findById(d.getEndpointId()).orElseThrow();
          Instant now = clock.instant();
          if (finalStatus != null && finalStatus >= 200 && finalStatus < 300) {
            d.delivered(finalStatus, now);
            e.deliverySucceeded();
          } else if (d.failed(
              finalStatus,
              finalError,
              now,
              props.retryBase(),
              props.maxAttempts(),
              jitter.nextDouble())) {
            e.deliveryExhausted(props.disableAfterFailedDeliveries());
            if (!e.isActive()) {
              log.warn(
                  "webhook desativado após entregas falhas seguidas: {}",
                  e.getId().toString().replaceAll("[^0-9a-f-]", ""));
            }
          }
        });
  }

  private int post(WebhookEndpoint endpoint, WebhookDelivery delivery) throws IOException {
    var uri = guard.check(endpoint.getUrl()); // de novo a cada entrega: esquema, credenciais, DNS
    String timestamp = Long.toString(clock.instant().getEpochSecond());
    byte[] secret =
        aead.decrypt(
            endpoint.getSecretEnc(), endpoint.getId().toString().getBytes(StandardCharsets.UTF_8));
    var request = new HttpPost(uri);
    request.setHeader("X-TenantHub-Event", delivery.getEventType());
    request.setHeader("X-TenantHub-Delivery", delivery.getId().toString());
    request.setHeader("X-TenantHub-Timestamp", timestamp);
    request.setHeader(
        "X-TenantHub-Signature", "v1=" + sign(secret, timestamp, delivery.getPayload()));
    request.setEntity(new StringEntity(delivery.getPayload(), ContentType.APPLICATION_JSON));
    // só o status interessa; fechar sem ler o corpo evita que um receptor hostil prenda a thread
    // com um corpo enorme
    try (var response = http.executeOpen(null, request, null)) {
      return response.getCode();
    }
  }

  static String sign(byte[] secret, String timestamp, String body) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(secret, "HmacSHA256"));
      return HexFormat.of()
          .formatHex(mac.doFinal((timestamp + "." + body).getBytes(StandardCharsets.UTF_8)));
    } catch (java.security.GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }
}
