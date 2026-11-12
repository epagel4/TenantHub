package dev.tenanthub.gateway;

import java.time.Clock;
import java.util.List;
import java.util.UUID;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.SecurityWebFiltersOrder;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.reactive.CorsConfigurationSource;
import org.springframework.web.cors.reactive.UrlBasedCorsConfigurationSource;
import org.springframework.web.reactive.function.client.WebClient;

/**
 * O gateway valida o JWT (para limitar por tenant e barrar lixo na borda), mas o core-service e o
 * auth-server validam de novo: o gateway não é a única barreira (E-04).
 */
@Configuration(proxyBeanMethods = false)
@EnableWebFluxSecurity
class SecurityConfig {

  @Bean
  SecurityWebFilterChain security(
      ServerHttpSecurity http,
      ReactiveJwtDecoder decoder,
      WebClient.Builder webClient,
      GatewayProperties props,
      Clock clock) {
    var apiKeys = new ApiKeyExchange(webClient, props, clock);
    return http.authorizeExchange(
            a ->
                a.pathMatchers("/actuator/health/**")
                    .permitAll()
                    .pathMatchers(HttpMethod.OPTIONS, "/api/**")
                    .permitAll()
                    .pathMatchers("/api/**")
                    .authenticated()
                    .anyExchange()
                    .denyAll())
        .oauth2ResourceServer(rs -> rs.jwt(j -> j.jwtDecoder(decoder)))
        .addFilterBefore(apiKeys, SecurityWebFiltersOrder.AUTHENTICATION)
        .cors(Customizer.withDefaults())
        // a API só devolve JSON: nada a carregar, nada a embutir
        .headers(
            h ->
                h.contentSecurityPolicy(
                    c -> c.policyDirectives("default-src 'none'; frame-ancestors 'none'")))
        // API stateless com bearer token: sem cookie de sessão, nada para CSRF explorar
        .csrf(ServerHttpSecurity.CsrfSpec::disable)
        .requestCache(ServerHttpSecurity.RequestCacheSpec::disable)
        .securityContextRepository(
            org.springframework.security.web.server.context.NoOpServerSecurityContextRepository
                .getInstance())
        .build();
  }

  @Bean
  ReactiveJwtDecoder jwtDecoder(GatewayProperties props) {
    var decoder =
        NimbusReactiveJwtDecoder.withJwkSetUri(props.jwkSetUri())
            .jwsAlgorithm(SignatureAlgorithm.RS256)
            .build();
    decoder.setJwtValidator(
        new DelegatingOAuth2TokenValidator<>(
            JwtValidators.createDefaultWithIssuer(props.issuer()),
            new JwtClaimValidator<List<String>>(
                "aud", aud -> aud != null && aud.contains(props.audience())),
            new JwtClaimValidator<String>("tid", SecurityConfig::isUuid)));
    return decoder;
  }

  /** CORS restritivo (I-10): só as origens configuradas, sem credenciais de cookie. */
  @Bean
  CorsConfigurationSource cors(GatewayProperties props) {
    var c = new CorsConfiguration();
    c.setAllowedOrigins(props.corsOrigins());
    c.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE"));
    c.setAllowedHeaders(List.of("Authorization", "Content-Type"));
    c.setExposedHeaders(List.of("RateLimit", "RateLimit-Policy", "Retry-After", "X-Request-Id"));
    c.setAllowCredentials(false);
    c.setMaxAge(600L);
    var source = new UrlBasedCorsConfigurationSource();
    source.registerCorsConfiguration("/api/**", c);
    return source;
  }

  private static boolean isUuid(String value) {
    try {
      UUID.fromString(value);
      return true;
    } catch (RuntimeException e) {
      return false;
    }
  }
}
