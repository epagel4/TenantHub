package dev.tenanthub.core.security;

import dev.tenanthub.core.audit.AuditFilter;
import dev.tenanthub.core.audit.AuditLog;
import dev.tenanthub.core.tenancy.TenantContextFilter;
import java.time.Clock;
import java.util.List;
import java.util.UUID;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Resource server completo: valida o JWT por conta própria mesmo atrás do gateway (E-04).
 *
 * <p>Ameaça S-03: só RS256 e só chaves do JWKS configurado. {@code jku}, {@code x5u} e {@code jwk}
 * do header são ignorados, e {@code alg=none} ou HS256 nem chegam à verificação. Além disso o token
 * precisa ter {@code iss}, {@code aud}, {@code exp} e {@code nbf} válidos e um {@code tid} UUID.
 */
@Configuration(proxyBeanMethods = false)
@EnableMethodSecurity
public class SecurityConfig {

  @Bean
  SecurityFilterChain api(HttpSecurity http, AuditLog audit, Clock clock) throws Exception {
    http.authorizeHttpRequests(
            a ->
                a.requestMatchers("/actuator/health/**", "/error")
                    .permitAll()
                    .requestMatchers("/api/**")
                    .authenticated()
                    .anyRequest()
                    .denyAll())
        .oauth2ResourceServer(
            rs -> rs.jwt(j -> j.jwtAuthenticationConverter(new TenantJwtConverter())))
        // API só com bearer token, sem cookie: não há sessão para CSRF explorar.
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .csrf(AbstractHttpConfigurer::disable)
        .addFilterAfter(new TenantContextFilter(), BearerTokenAuthenticationFilter.class)
        .addFilterAfter(new AuditFilter(audit, clock), TenantContextFilter.class);
    return http.build();
  }

  @Bean
  JwtDecoder jwtDecoder(CoreProperties props) {
    NimbusJwtDecoder decoder =
        NimbusJwtDecoder.withJwkSetUri(props.jwkSetUri())
            .jwsAlgorithm(SignatureAlgorithm.RS256)
            .build();
    decoder.setJwtValidator(
        new DelegatingOAuth2TokenValidator<>(
            JwtValidators.createDefaultWithIssuer(props.issuer()),
            new JwtClaimValidator<List<String>>(
                "aud", aud -> aud != null && aud.contains(props.audience())),
            tenantIdValidator()));
    return decoder;
  }

  private static OAuth2TokenValidator<Jwt> tenantIdValidator() {
    OAuth2Error invalid = new OAuth2Error("invalid_token", "tid claim missing or malformed", null);
    return jwt -> {
      try {
        UUID.fromString(jwt.getClaimAsString("tid"));
        return OAuth2TokenValidatorResult.success();
      } catch (RuntimeException e) {
        return OAuth2TokenValidatorResult.failure(invalid);
      }
    };
  }
}
