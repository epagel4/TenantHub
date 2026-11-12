package dev.tenanthub.auth.config;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import dev.tenanthub.auth.apikeys.ApiKeyGrant;
import dev.tenanthub.auth.apikeys.ApiKeys;
import dev.tenanthub.auth.events.SecurityEvents;
import dev.tenanthub.auth.keys.SigningKeyStore;
import dev.tenanthub.auth.login.LoginHandlers;
import dev.tenanthub.auth.login.LoginRateLimitFilter;
import dev.tenanthub.auth.mfa.MfaPendingAuthentication;
import dev.tenanthub.auth.token.HashingAuthorizationService;
import dev.tenanthub.auth.token.PublicClientRefreshTokenAuthentication;
import dev.tenanthub.auth.token.RefreshTokenReuseDetector;
import dev.tenanthub.auth.token.TenantClaimsCustomizer;
import dev.tenanthub.crypto.Aead;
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
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationProvider;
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
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;

@Configuration(proxyBeanMethods = false)
public class AuthorizationServerConfig {

  @Bean
  @Order(1)
  SecurityFilterChain authorizationServerChain(
      HttpSecurity http,
      RegisteredClientRepository clients,
      OAuth2AuthorizationService authorizations,
      JdbcClient jdbc,
      SecurityEvents events,
      Clock clock,
      ApiKeys apiKeys,
      OAuth2TokenGenerator<?> tokenGenerator,
      AuthProperties props)
      throws Exception {
    var as = OAuth2AuthorizationServerConfigurer.authorizationServer();
    http.securityMatcher(as.getEndpointsMatcher())
        .with(
            as,
            c ->
                c.oidc(Customizer.withDefaults())
                    // reuso de refresh token revoga a família (S-04)
                    .tokenEndpoint(
                        te ->
                            te.accessTokenRequestConverter(new ApiKeyGrant.Converter())
                                .authenticationProvider(
                                    new ApiKeyGrant.Provider(apiKeys, tokenGenerator))
                                .authenticationProviders(
                                    providers ->
                                        providers.replaceAll(
                                            p ->
                                                p
                                                        instanceof
                                                        OAuth2RefreshTokenAuthenticationProvider
                                                    ? new RefreshTokenReuseDetector(
                                                        p, authorizations, jdbc, events, clock)
                                                    : p)))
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
        // A SPA troca o code e renova tokens direto do browser: CORS só para as origens das
        // redirect_uris
        .cors(c -> c.configurationSource(spaCors(props)))
        .exceptionHandling(
            e ->
                e.defaultAuthenticationEntryPointFor(
                    // senha já conferida e MFA pendente: volta para o segundo fator, não para o
                    // login
                    (req, res, ex) -> {
                      // o ExceptionTranslationFilter já limpou o contexto: o estado vem da sessão
                      if (MfaPendingAuthentication.isPending(req)) {
                        res.sendRedirect("/mfa");
                      } else {
                        new LoginUrlAuthenticationEntryPoint("/login").commence(req, res, ex);
                      }
                    },
                    browser()))
        // /userinfo é protegido pelo próprio access token
        .oauth2ResourceServer(rs -> rs.jwt(Customizer.withDefaults()));
    return http.build();
  }

  private static org.springframework.web.cors.CorsConfigurationSource spaCors(
      AuthProperties props) {
    var c = new org.springframework.web.cors.CorsConfiguration();
    c.setAllowedOrigins(List.of(formActionOrigins(props.spaRedirectUris()).split(" ")));
    c.setAllowedMethods(List.of("GET", "POST"));
    c.setAllowedHeaders(List.of("Authorization", "Content-Type"));
    c.setAllowCredentials(false); // nada de cookie entre origens: a SPA usa só os tokens
    var source = new org.springframework.web.cors.UrlBasedCorsConfigurationSource();
    source.registerCorsConfiguration("/**", c);
    return source;
  }

  private static String formActionOrigins(List<String> redirectUris) {
    return redirectUris.stream()
        .map(java.net.URI::create)
        .map(u -> u.getScheme() + "://" + u.getAuthority())
        .distinct()
        .collect(java.util.stream.Collectors.joining(" "));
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
  SecurityFilterChain loginChain(HttpSecurity http, LoginHandlers handlers, AuthProperties props)
      throws Exception {
    // CSRF, troca do id de sessão no login e cabeçalhos de segurança: padrões do Spring Security
    // (S-11).
    http.authorizeHttpRequests(
            a ->
                a.requestMatchers("/actuator/health/**", "/error")
                    .permitAll()
                    .requestMatchers("/mfa")
                    .hasAuthority(MfaPendingAuthentication.AUTHORITY)
                    .anyRequest()
                    .authenticated())
        .formLogin(f -> f.successHandler(handlers.success()).failureHandler(handlers.failure()))
        // CSP das páginas de login/MFA: nenhum script, estilo ou recurso externo. O form-action
        // lista as
        // origens das redirect_uris: o Chrome aplica a diretiva também ao redirect final do OAuth2.
        .headers(
            h ->
                h.contentSecurityPolicy(
                    c ->
                        c.policyDirectives(
                            "default-src 'none'; img-src 'self' data:; form-action 'self' "
                                + formActionOrigins(props.spaRedirectUris())
                                + "; frame-ancestors 'none'; base-uri 'none'")))
        // preflight (OPTIONS) do /oauth2/token não casa com o matcher do SAS (só POST): cai aqui
        .cors(c -> c.configurationSource(spaCors(props)))
        .securityContext(c -> c.securityContextRepository(LoginHandlers.CONTEXTS))
        .addFilterBefore(
            new LoginRateLimitFilter(props.loginAttemptsPerMinute()),
            UsernamePasswordAuthenticationFilter.class);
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

  /** Tokens só como hash no banco (A4); ver HashingAuthorizationService. */
  @Bean
  OAuth2AuthorizationService authorizationService(
      JdbcOperations jdbc, RegisteredClientRepository clients) {
    return new HashingAuthorizationService(new JdbcOAuth2AuthorizationService(jdbc, clients));
  }

  @Bean
  Aead aead(AuthProperties props) {
    return Aead.fromBase64(props.kek());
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
  UserDetailsService userDetailsService(JdbcClient jdbc, Clock clock) {
    // DaoAuthenticationProvider já compara contra um hash fictício quando o usuário não existe
    // (I-11).
    return email ->
        jdbc.sql(
                "SELECT email, password_hash, enabled, locked_until FROM users"
                    + " WHERE lower(email) = lower(?)")
            .param(email)
            .query(
                (rs, i) ->
                    User.withUsername(rs.getString(1))
                        .password(rs.getString(2))
                        .disabled(!rs.getBoolean(3))
                        // bloqueada: o DaoAuthenticationProvider recusa antes de checar a senha
                        // (D-03)
                        .accountLocked(
                            rs.getTimestamp(4) != null
                                && rs.getTimestamp(4).toInstant().isAfter(clock.instant()))
                        .build())
            .optional()
            .orElseThrow(() -> new UsernameNotFoundException("user not found"));
  }
}
