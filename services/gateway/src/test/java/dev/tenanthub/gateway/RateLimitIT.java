package dev.tenanthub.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.reactive.server.EntityExchangeResult;

/** Rate limit por tenant e plano com headers RateLimit-* (D-01). Testes: FREE=5/min, PRO=20/min. */
class RateLimitIT extends GatewayIntegrationTest {

  private EntityExchangeResult<byte[]> call(String token) {
    return client()
        .get()
        .uri("/api/projects")
        .header("Authorization", "Bearer " + token)
        .exchange()
        .expectBody()
        .returnResult();
  }

  @Test
  void freeTenantGetsFiveRequestsPerMinuteThen429() {
    String token = Upstreams.user(UUID.randomUUID(), "FREE");
    var statuses = new ArrayList<Integer>();
    EntityExchangeResult<byte[]> last = null;
    for (int i = 0; i < 6; i++) {
      last = call(token);
      statuses.add(last.getStatus().value());
    }
    assertThat(statuses).containsExactly(200, 200, 200, 200, 200, 429);
    var h = last.getResponseHeaders();
    assertThat(h.getFirst("RateLimit-Policy")).isEqualTo("\"free\";q=5;w=60");
    assertThat(h.getFirst("RateLimit")).matches("\"free\";r=0;t=\\d+");
    assertThat(Long.parseLong(h.getFirst("Retry-After"))).isBetween(1L, 60L);
  }

  @Test
  void successfulResponsesAnnounceTheRemainingQuota() {
    String token = Upstreams.user(UUID.randomUUID(), "PRO");
    var first = call(token).getResponseHeaders();
    assertThat(first.getFirst("RateLimit-Policy")).isEqualTo("\"pro\";q=20;w=60");
    assertThat(first.getFirst("RateLimit")).startsWith("\"pro\";r=19;t=");
    assertThat(first.getFirst("Retry-After")).isNull();
  }

  @Test
  void tenantsHaveIndependentQuotas() {
    String noisy = Upstreams.user(UUID.randomUUID(), "FREE");
    for (int i = 0; i < 6; i++) {
      call(noisy);
    }
    assertThat(call(noisy).getStatus().value()).isEqualTo(429);
    assertThat(call(Upstreams.user(UUID.randomUUID(), "FREE")).getStatus().value()).isEqualTo(200);
  }

  @Test
  void allCredentialsOfATenantShareItsQuota() {
    UUID tenant = UUID.randomUUID();
    for (int i = 0; i < 5; i++) {
      assertThat(call(Upstreams.token(tenant, "FREE", "user-" + i)).getStatus().value())
          .isEqualTo(200);
    }
    assertThat(call(Upstreams.token(tenant, "FREE", "another-user")).getStatus().value())
        .isEqualTo(429);
  }

  @Test
  void unknownPlanFallsBackToFree() {
    var h = call(Upstreams.user(UUID.randomUUID(), "PLATINUM")).getResponseHeaders();
    assertThat(h.getFirst("RateLimit-Policy")).isEqualTo("\"free\";q=5;w=60");
  }
}
