package dev.tenanthub.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.ArrayList;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.testcontainers.containers.GenericContainer;

/** Redis fora do ar: a API continua de pé com limite local por instância (decisão Q2, D-05). */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class RedisOutageIT {

  @SuppressWarnings("resource")
  static final GenericContainer<?> REDIS =
      new GenericContainer<>("redis:7.4.12-alpine").withExposedPorts(6379);

  static {
    REDIS.start();
  }

  @DynamicPropertySource
  static void gateway(DynamicPropertyRegistry r) {
    Upstreams.properties("redis://" + REDIS.getHost() + ":" + REDIS.getMappedPort(6379))
        .forEach((k, v) -> r.add(k, () -> v));
  }

  @LocalServerPort int port;

  @Test
  void fallsBackToALocalLimitWhenRedisIsDown() {
    var client =
        WebTestClient.bindToServer()
            .baseUrl("http://localhost:" + port)
            .responseTimeout(Duration.ofSeconds(10))
            .build();
    String token = Upstreams.user(UUID.randomUUID(), "FREE");
    client
        .get()
        .uri("/api/projects")
        .header("Authorization", "Bearer " + token)
        .exchange()
        .expectStatus()
        .isOk();

    REDIS.stop();

    var statuses = new ArrayList<Integer>();
    long start = System.nanoTime();
    for (int i = 0; i < 6; i++) {
      statuses.add(
          client
              .get()
              .uri("/api/projects")
              .header("Authorization", "Bearer " + token)
              .exchange()
              .returnResult(Void.class)
              .getStatus()
              .value());
    }
    assertThat(statuses)
        .as("local: 5 por instância, contados do zero")
        .containsExactly(200, 200, 200, 200, 200, 429);
    assertThat(Duration.ofNanos(System.nanoTime() - start))
        .as("timeout curto, não trava a API")
        .isLessThan(Duration.ofSeconds(8));
  }
}
