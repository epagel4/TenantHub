package dev.tenanthub.gateway;

import org.springframework.cloud.gateway.route.RouteLocator;
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.util.unit.DataSize;

/**
 * Uma origem de API para a SPA e as integrações: auth-server para identidade, core para o resto.
 */
@Configuration(proxyBeanMethods = false)
class RoutesConfig {

  @Bean
  RouteLocator routes(RouteLocatorBuilder routes, GatewayProperties p) {
    DataSize max = DataSize.ofBytes(p.maxBodyBytes());
    return routes
        .routes()
        .route(
            "auth-api",
            r ->
                r.order(-1)
                    .path(
                        "/api/members",
                        "/api/members/**",
                        "/api/me/mfa/**",
                        "/api/api-keys",
                        "/api/api-keys/**",
                        "/api/account",
                        "/api/account/**")
                    .filters(f -> f.setRequestSize(max))
                    .uri(p.authUri()))
        .route(
            "core-api", r -> r.path("/api/**").filters(f -> f.setRequestSize(max)).uri(p.coreUri()))
        .build();
  }
}
