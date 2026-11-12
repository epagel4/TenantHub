package dev.tenanthub.gateway;

import java.util.Set;
import java.util.UUID;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * Primeiro filtro de tudo (S-07, T-07): headers que só a infraestrutura pode definir são removidos
 * da requisição do cliente. O gateway grava de novo X-Forwarded-For/Proto (a partir da conexão
 * real) e o X-Request-Id, que também volta na resposta para correlação.
 */
@Component
@Order(-300)
class HeaderSanitizer implements WebFilter {

  static final Set<String> CLIENT_FORBIDDEN =
      Set.of(
          "x-tenant-id",
          "x-user-id",
          "x-forwarded-for",
          "x-forwarded-host",
          "x-forwarded-proto",
          "x-forwarded-port",
          "x-forwarded-prefix",
          "forwarded",
          "x-real-ip",
          "x-request-id");

  @Override
  public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
    String requestId = UUID.randomUUID().toString();
    var request =
        exchange
            .getRequest()
            .mutate()
            .headers(
                h -> {
                  h.keySet().removeIf(name -> CLIENT_FORBIDDEN.contains(name.toLowerCase()));
                  h.set("X-Request-Id", requestId);
                })
            .build();
    exchange.getResponse().getHeaders().set("X-Request-Id", requestId);
    return chain.filter(exchange.mutate().request(request).build());
  }
}
