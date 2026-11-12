package dev.tenanthub.auth.config;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import dev.tenanthub.auth.keys.SigningKeyStore;
import dev.tenanthub.auth.token.PublicClientRefreshTokenAuthentication;
import dev.tenanthub.auth.token.TenantClaimsCustomizer;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.keygen.Base64StringKeyGenerator;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.DelegatingOAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;

@Configuration(proxyBeanMethods = false)
public class AuthorizationServerConfig {

  @Bean
  @Order(1)
  SecurityFilterChain authorizationServerChain(
      HttpSecurity http, RegisteredClientRepository clients) throws Exception {
    var as = OAuth2AuthorizationServerConfigurer.authorizationServer();
    http.securityMatcher(as.getEndpointsMatcher())
        .with(
            as,
            c ->
                c.oidc(Customizer.withDefaults())
                    .clientAuthentication(
                        ca ->
                            ca.authenticationConverter(
                                    new PublicClientRefreshTokenAuthentication.Converter())
                                .authenticationProviders(
                                    p ->
                                        p.addFirst(
                                            new PublicClientRefreshTokenAuthentication.Provider(
                                                clients)))))
        .authorizeHttpRequests(a -> a.anyRequest().authenticated())
        .exceptionHandling(
            e ->
                e.defaultAuthenticationEntryPointFor(
                    new LoginUrlAuthenticationEntryPoint("/login"), browser()))
        // /userinfo é protegido pelo próprio access token
        .oauth2ResourceServer(rs -> rs.jwt(Customizer.withDefaults()));
    return http.build();
  }

  // Só navegação explícita (Accept: text/html) vai para o login; Accept ausente ou curinga recebe
  // 401.
  private static MediaTypeRequestMatcher browser() {
    var m = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
    m.setIgnoredMediaTypes(Set.of(MediaType.ALL));
    return m;
  }

  /** API própria (/api/members): bearer token emitido por este servidor, sem sessão nem CSRF. */
  @Bean
  @Order(2)
  SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
    http.securityMatcher("/api/**")
        .authorizeHttpRequests(a -> a.anyRequest().authenticated())
        .oauth2ResourceServer(rs -> rs.jwt(Customizer.withDefaults()))
        .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .csrf(AbstractHttpConfigurer::disable);
    return http.build();
  }

  @Bean
  @Order(3)
  SecurityFilterChain loginChain(HttpSecurity http) throws Exception {
    // CSRF, troca do id de sessão no login e cabeçalhos de segurança: padrões do Spring Security
    // (S-11).
    http.authorizeHttpRequests(
            a ->
                a.requestMatchers("/actuator/health/**", "/error")
                    .permitAll()
                    .anyRequest()
                    .authenticated())
        .formLogin(Customizer.withDefaults());
    return http.build();
  }

  @Bean
  AuthorizationServerSettings authorizationServerSettings(AuthProperties props) {
    return AuthorizationServerSettings.builder().issuer(props.issuer()).build();
  }

  @Bean
  RegisteredClientRepository registeredClientRepository(JdbcOperations jdbc) {
    return new JdbcRegisteredClientRepository(jdbc);
  }

  @Bean
  OAuth2AuthorizationService authorizationService(
      JdbcOperations jdbc, RegisteredClientRepository clients) {
    return new JdbcOAuth2AuthorizationService(jdbc, clients);
  }

  /** JWKS publicado: chave ativa + aposentadas em retenção (só a parte pública sai no endpoint). */
  @Bean
  JWKSource<SecurityContext> jwkSource(SigningKeyStore keys) {
    return (selector, ctx) -> selector.select(new JWKSet(keys.publishedKeys()));
  }

  /** Assinatura usa só a chave ativa; com várias chaves no JWKS o encoder não saberia qual usar. */
  @Bean
  JwtEncoder jwtEncoder(SigningKeyStore keys) {
    return new NimbusJwtEncoder((selector, ctx) -> selector.select(new JWKSet(keys.activeKey())));
  }

  /** Usado em /userinfo e /api/**: mesmas exigências do core-service (iss, aud, tid). */
  @Bean
  JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource, AuthProperties props) {
    var decoder = (NimbusJwtDecoder) OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
    decoder.setJwtValidator(
        new DelegatingOAuth2TokenValidator<>(
            JwtValidators.createDefaultWithIssuer(props.issuer()),
            new JwtClaimValidator<List<String>>(
                "aud", aud -> aud != null && aud.contains(props.audience())),
            new JwtClaimValidator<String>("tid", tid -> isUuid(tid))));
    return decoder;
  }

  private static boolean isUuid(String value) {
    try {
      UUID.fromString(value);
      return true;
    } catch (RuntimeException e) {
      return false;
    }
  }

  @Bean
  OAuth2TokenGenerator<?> tokenGenerator(
      JwtEncoder encoder, TenantClaimsCustomizer customizer, Clock clock) {
    var jwt = new JwtGenerator(encoder);
    jwt.setJwtCustomizer(customizer);
    // Igual ao OAuth2RefreshTokenGenerator, mas sem a exclusão de clientes públicos
    // (ver PublicClientRefreshTokenAuthentication). 96 bytes aleatórios, base64url.
    var keyGen = new Base64StringKeyGenerator(Base64.getUrlEncoder().withoutPadding(), 96);
    OAuth2TokenGenerator<OAuth2RefreshToken> refresh =
        ctx -> {
          if (!OAuth2TokenType.REFRESH_TOKEN.equals(ctx.getTokenType())) {
            return null;
          }
          Instant now = clock.instant();
          return new OAuth2RefreshToken(
              keyGen.generateKey(),
              now,
              now.plus(ctx.getRegisteredClient().getTokenSettings().getRefreshTokenTimeToLive()));
        };
    return new DelegatingOAuth2TokenGenerator(jwt, refresh);
  }

  @Bean
  PasswordEncoder passwordEncoder() {
    // Argon2id; o prefixo {argon2} no hash deixa trocar de algoritmo sem migração forçada.
    return new DelegatingPasswordEncoder(
        "argon2", Map.of("argon2", Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()));
  }

  @Bean
  UserDetailsService userDetailsService(JdbcClient jdbc) {
    // DaoAuthenticationProvider já compara contra um hash fictício quando o usuário não existe
    // (I-11).
    return email ->
        jdbc.sql("SELECT email, password_hash, enabled FROM users WHERE lower(email) = lower(?)")
            .param(email)
            .query(
                (rs, i) ->
                    User.withUsername(rs.getString(1))
                        .password(rs.getString(2))
                        .disabled(!rs.getBoolean(3))
                        .build())
            .optional()
            .orElseThrow(() -> new UsernameNotFoundException("user not found"));
  }
}
