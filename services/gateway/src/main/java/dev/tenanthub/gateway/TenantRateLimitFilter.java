package dev.tenanthub.gateway;

import java.util.Optional;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Limite por tenant e plano (D-01), depois da autenticação: tenant e plano vêm do JWT validado,
 * nunca de header. Usuários, integrações client_credentials e API keys do mesmo tenant dividem o
 * mesmo balde: o contrato é por tenant.
 */
@Component
class TenantRateLimitFilter implements GlobalFilter, Ordered {

  private final RateLimiter limiter;
  private final GatewayProperties props;

  TenantRateLimitFilter(RateLimiter limiter, GatewayProperties props) {
    this.limiter = limiter;
    this.props = props;
  }

  @Override
  public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
    // Optional explícito: um 429 completa vazio, e isso não pode ser confundido com "sem principal"
    return exchange
        .getPrincipal()
        .filter(JwtAuthenticationToken.class::isInstance)
        .cast(JwtAuthenticationToken.class)
        .map(Optional::of)
        .defaultIfEmpty(Optional.empty())
        .flatMap(
            auth -> auth.isEmpty() ? chain.filter(exchange) : limit(auth.get(), exchange, chain));
  }

  private Mono<Void> limit(
      JwtAuthenticationToken auth, ServerWebExchange exchange, GatewayFilterChain chain) {
    String tenant = auth.getToken().getClaimAsString("tid");
    String plan = auth.getToken().getClaimAsString("plan");
    int limit = props.limitFor(plan);
    String policy = props.plans().containsKey(plan) ? plan.toLowerCase() : "free";
    return Mono.fromFuture(() -> limiter.consume("tenant:" + tenant, policy, limit))
        .flatMap(
            r -> {
              r.writeTo(exchange.getResponse());
              if (r.allowed()) {
                return chain.filter(exchange);
              }
              exchange.getResponse().setStatusCode(HttpStatus.TOO_MANY_REQUESTS);
              return exchange.getResponse().setComplete();
            });
  }

  @Override
  public int getOrder() {
    return Ordered.HIGHEST_PRECEDENCE;
  }
}
