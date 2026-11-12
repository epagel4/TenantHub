package dev.tenanthub.gateway;

import java.net.InetSocketAddress;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * Limite por IP antes da autenticação (D-03): uma enxurrada de tokens ou API keys inválidos é
 * barrada sem validar JWT nem chamar o auth-server. O IP é o da conexão, nunca o X-Forwarded-For.
 */
@Component
@Order(-200)
class IpRateLimitFilter implements WebFilter {

  private final RateLimiter limiter;
  private final int perMinute;

  IpRateLimitFilter(RateLimiter limiter, GatewayProperties props) {
    this.limiter = limiter;
    this.perMinute = props.perIpPerMinute();
  }

  @Override
  public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
    if (!exchange.getRequest().getPath().value().startsWith("/api/")) {
      return chain.filter(exchange);
    }
    InetSocketAddress remote = exchange.getRequest().getRemoteAddress();
    String ip = remote == null ? "unknown" : remote.getAddress().getHostAddress();
    return Mono.fromFuture(() -> limiter.consume("ip:" + ip, "ip", perMinute))
        .flatMap(
            r -> {
              if (r.allowed()) {
                return chain.filter(exchange);
              }
              r.writeTo(exchange.getResponse());
              exchange.getResponse().setStatusCode(HttpStatus.TOO_MANY_REQUESTS);
              return exchange.getResponse().setComplete();
            });
  }
}
