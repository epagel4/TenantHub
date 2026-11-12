package dev.tenanthub.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;

/**
 * Roteamento, autenticação, saneamento de headers, CORS, limite de corpo e API keys (S-05, S-07,
 * I-10, D-02).
 */
class GatewayIT extends GatewayIntegrationTest {

  private final String token = Upstreams.user(UUID.randomUUID(), "ENTERPRISE");

  private JsonNode get(String path) {
    return client()
        .get()
        .uri(path)
        .header("Authorization", "Bearer " + token)
        .exchange()
        .expectStatus()
        .isOk()
        .expectBody(JsonNode.class)
        .returnResult()
        .getResponseBody();
  }

  @Test
  void routesIdentityPathsToTheAuthServerAndTheRestToCore() {
    assertThat(get("/api/projects").get("service").asText()).isEqualTo("core");
    assertThat(get("/api/me").get("service").asText()).isEqualTo("core");
    assertThat(get("/api/members").get("service").asText()).isEqualTo("auth");
    assertThat(get("/api/api-keys").get("service").asText()).isEqualTo("auth");
    assertThat(get("/api/me/mfa/enrollment").get("service").asText()).isEqualTo("auth");
    assertThat(get("/api/account/export").get("service").asText()).isEqualTo("auth");
    assertThat(get("/api/privacy/me/export").get("service").asText()).isEqualTo("core");
  }

  @Test
  void clientCannotForgeInfrastructureHeaders() {
    var result =
        client()
            .get()
            .uri("/api/projects")
            .header("Authorization", "Bearer " + token)
            .header("X-Tenant-Id", UUID.randomUUID().toString())
            .header("X-User-Id", "admin")
            .header("X-Forwarded-For", "6.6.6.6")
            .header("Forwarded", "for=6.6.6.6")
            .header("X-Request-Id", "evil")
            .exchange()
            .expectStatus()
            .isOk()
            .expectBody(JsonNode.class)
            .returnResult();
    JsonNode seen = result.getResponseBody().get("headers");
    assertThat(seen.has("x-tenant-id")).isFalse();
    assertThat(seen.has("x-user-id")).isFalse();
    assertThat(seen.path("forwarded").asText())
        .as("Forwarded é regerado pelo gateway")
        .doesNotContain("6.6.6.6");
    assertThat(seen.get("x-forwarded-for").asText()).doesNotContain("6.6.6.6");
    assertThat(seen.get("x-request-id").asText())
        .isNotEqualTo("evil")
        .isEqualTo(result.getResponseHeaders().getFirst("X-Request-Id"));
    assertThat(seen.get("authorization").asText()).isEqualTo("Bearer " + token);
  }

  @Test
  void missingForgedOrUnexpectedTokensNeverReachUpstream() {
    int before = Upstreams.coreCalls.get();
    client().get().uri("/api/projects").exchange().expectStatus().isUnauthorized();
    client()
        .get()
        .uri("/api/projects")
        .header("Authorization", "Bearer abc.def.ghi")
        .exchange()
        .expectStatus()
        .isUnauthorized();
    client()
        .get()
        .uri("/internal/admin")
        .header("Authorization", "Bearer " + token)
        .exchange()
        .expectStatus()
        .isForbidden();
    assertThat(Upstreams.coreCalls.get()).isEqualTo(before);
  }

  @Test
  void oversizedBodiesAreRejectedAtTheEdge() {
    client()
        .post()
        .uri("/api/projects")
        .header("Authorization", "Bearer " + token)
        .contentType(MediaType.APPLICATION_JSON)
        .bodyValue("{\"name\":\"" + "x".repeat(70_000) + "\"}")
        .exchange()
        .expectStatus()
        .isEqualTo(413);
  }

  @Test
  void corsAllowsOnlyTheConfiguredOrigin() {
    client()
        .method(HttpMethod.OPTIONS)
        .uri("/api/projects")
        .header("Origin", "https://app.tenanthub.test")
        .header("Access-Control-Request-Method", "POST")
        .header("Access-Control-Request-Headers", "authorization,content-type")
        .exchange()
        .expectStatus()
        .isOk()
        .expectHeader()
        .valueEquals("Access-Control-Allow-Origin", "https://app.tenanthub.test")
        .expectHeader()
        .doesNotExist("Access-Control-Allow-Credentials");
    client()
        .method(HttpMethod.OPTIONS)
        .uri("/api/projects")
        .header("Origin", "https://evil.test")
        .header("Access-Control-Request-Method", "POST")
        .exchange()
        .expectStatus()
        .isForbidden()
        .expectHeader()
        .doesNotExist("Access-Control-Allow-Origin");
  }

  @Test
  void apiKeyIsExchangedOnceAndNeverForwarded() {
    int before = Upstreams.tokenCalls.get();
    for (int i = 0; i < 3; i++) {
      JsonNode seen =
          client()
              .get()
              .uri("/api/projects")
              .header("X-API-Key", Upstreams.VALID_API_KEY)
              .exchange()
              .expectStatus()
              .isOk()
              .expectBody(JsonNode.class)
              .returnResult()
              .getResponseBody()
              .get("headers");
      assertThat(seen.has("x-api-key")).isFalse();
      assertThat(seen.get("authorization").asText()).startsWith("Bearer ey");
    }
    assertThat(Upstreams.tokenCalls.get() - before)
        .as("trocas no auth-server (cache)")
        .isEqualTo(1);
  }

  @Test
  void invalidApiKeysAreRejectedAndNegativelyCached() {
    String wrong = "th_live_cccccccccccc_" + "d".repeat(52);
    int before = Upstreams.tokenCalls.get();
    client()
        .get()
        .uri("/api/projects")
        .header("X-API-Key", wrong)
        .exchange()
        .expectStatus()
        .isUnauthorized();
    client()
        .get()
        .uri("/api/projects")
        .header("X-API-Key", wrong)
        .exchange()
        .expectStatus()
        .isUnauthorized();
    client()
        .get()
        .uri("/api/projects")
        .header("X-API-Key", "not-a-key")
        .exchange()
        .expectStatus()
        .isUnauthorized();
    assertThat(Upstreams.tokenCalls.get() - before).isEqualTo(1);
  }

  @Test
  void apiKeyTogetherWithABearerTokenIsAmbiguous() {
    client()
        .get()
        .uri("/api/projects")
        .header("X-API-Key", Upstreams.VALID_API_KEY)
        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
        .exchange()
        .expectStatus()
        .isBadRequest();
  }
}
