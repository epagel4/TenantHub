package dev.tenanthub.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Flux;

/**
 * Critério de aceite: o plano Free é respeitado sob carga concorrente distribuída entre várias
 * instâncias do gateway. São três instâncias, um Redis, e 60 requisições simultâneas do mesmo
 * tenant FREE (5/min): exatamente 5 passam.
 */
class MultiInstanceRateLimitIT extends GatewayIntegrationTest {

  @Test
  void freePlanLimitHoldsAcrossInstancesUnderConcurrentLoad() {
    try (var second = startInstance();
        var third = startInstance()) {
      List<Integer> ports = List.of(port, port(second), port(third));
      String token = Upstreams.user(UUID.randomUUID(), "FREE");

      List<Integer> statuses =
          Flux.range(0, 60)
              .flatMap(
                  i ->
                      WebClient.create("http://localhost:" + ports.get(i % 3))
                          .get()
                          .uri("/api/projects")
                          .header("Authorization", "Bearer " + token)
                          .exchangeToMono(r -> r.releaseBody().thenReturn(r.statusCode().value())),
                  60)
              .collectList()
              .block();

      assertThat(statuses).hasSize(60);
      assertThat(statuses.stream().filter(s -> s == 200).count()).isEqualTo(5);
      assertThat(statuses.stream().filter(s -> s == 429).count()).isEqualTo(55);
    }
  }

  private static org.springframework.context.ConfigurableApplicationContext startInstance() {
    // argumentos de linha de comando: precedência sobre o application.yml (properties() seria só
    // default)
    var args = new java.util.ArrayList<String>();
    Upstreams.properties(redisUri()).forEach((k, v) -> args.add("--" + k + "=" + v));
    args.add("--server.port=0");
    return new SpringApplicationBuilder(GatewayApplication.class).run(args.toArray(String[]::new));
  }

  private static int port(org.springframework.context.ConfigurableApplicationContext ctx) {
    return ctx.getEnvironment().getRequiredProperty("local.server.port", Integer.class);
  }
}
