package dev.tenanthub.auth.config;

import dev.tenanthub.auth.apikeys.ApiKeyGrant;
import dev.tenanthub.auth.token.TenantClaimsCustomizer;
import java.time.Duration;
import java.util.UUID;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.core.annotation.Order;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.transaction.annotation.Transactional;

/**
 * Dados de demonstração (decisão Q4: tenants por seed, sem cadastro self-service). Idempotente.
 *
 * <ul>
 *   <li>acme (PRO): alice OWNER, bob MEMBER; globex (FREE): carol OWNER, bob VIEWER
 *   <li>tenanthub-spa: cliente público, Authorization Code + PKCE + refresh rotativo
 *   <li>acme-integration: cliente confidencial M2M do tenant acme
 * </ul>
 */
@Order(1)
@ConditionalOnProperty("tenanthub.demo-seed.enabled")
@org.springframework.stereotype.Component
class DemoSeeder implements ApplicationRunner {

  static final UUID ACME = UUID.fromString("00000000-0000-0000-0000-00000000ac01");
  static final UUID GLOBEX = UUID.fromString("00000000-0000-0000-0000-00000000610b");

  private final JdbcClient jdbc;
  private final RegisteredClientRepository clients;
  private final PasswordEncoder encoder;
  private final AuthProperties props;

  DemoSeeder(
      JdbcClient jdbc,
      RegisteredClientRepository clients,
      PasswordEncoder encoder,
      AuthProperties props) {
    this.jdbc = jdbc;
    this.clients = clients;
    this.encoder = encoder;
    this.props = props;
  }

  @Override
  @Transactional
  public void run(ApplicationArguments args) {
    var seed = props.demoSeed();
    if (seed.password() == null
        || seed.password().isBlank()
        || seed.m2mSecret() == null
        || seed.m2mSecret().isBlank()
        || seed.gatewaySecret() == null
        || seed.gatewaySecret().isBlank()) {
      throw new IllegalStateException(
          "demo seed needs DEMO_PASSWORD, DEMO_M2M_SECRET and GATEWAY_CLIENT_SECRET");
    }
    tenant(ACME, "acme", "Acme Corp", "PRO");
    tenant(GLOBEX, "globex", "Globex", "FREE");
    UUID alice = user("alice@acme.test", seed.password());
    UUID bob = user("bob@acme.test", seed.password());
    UUID carol = user("carol@globex.test", seed.password());
    member(alice, ACME, "OWNER");
    member(bob, ACME, "MEMBER");
    member(carol, GLOBEX, "OWNER");
    member(bob, GLOBEX, "VIEWER");

    if (clients.findByClientId("tenanthub-spa") == null) {
      clients.save(
          RegisteredClient.withId(UUID.randomUUID().toString())
              .clientId("tenanthub-spa")
              .clientName("TenantHub SPA")
              .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
              .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
              .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
              .redirectUris(uris -> uris.addAll(props.spaRedirectUris()))
              .scope(OidcScopes.OPENID)
              .scope(OidcScopes.PROFILE)
              // PKCE obrigatório (S256; "plain" o SAS já rejeita); app first-party, sem tela de
              // consentimento.
              .clientSettings(
                  ClientSettings.builder()
                      .requireProofKey(true)
                      .requireAuthorizationConsent(false)
                      .build())
              .tokenSettings(
                  TokenSettings.builder()
                      .authorizationCodeTimeToLive(Duration.ofSeconds(60))
                      .accessTokenTimeToLive(Duration.ofMinutes(5))
                      .refreshTokenTimeToLive(Duration.ofHours(8))
                      .reuseRefreshTokens(false)
                      .build())
              .build());
    }
    if (clients.findByClientId("tenanthub-gateway") == null) {
      // O gateway troca API keys por access tokens (ADR-0004); nenhum outro grant.
      clients.save(
          RegisteredClient.withId(UUID.randomUUID().toString())
              .clientId("tenanthub-gateway")
              .clientName("TenantHub gateway")
              .clientSecret(encoder.encode(seed.gatewaySecret()))
              .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
              .authorizationGrantType(ApiKeyGrant.TYPE)
              .tokenSettings(
                  TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(5)).build())
              .build());
    }
    if (clients.findByClientId("acme-integration") == null) {
      clients.save(
          RegisteredClient.withId(UUID.randomUUID().toString())
              .clientId("acme-integration")
              .clientName("Acme integration")
              .clientSecret(encoder.encode(seed.m2mSecret()))
              .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
              .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
              .scope("projects:read")
              .scope("projects:write")
              .clientSettings(
                  ClientSettings.builder()
                      .setting(TenantClaimsCustomizer.CLIENT_TENANT_SETTING, ACME.toString())
                      .build())
              .tokenSettings(
                  TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(5)).build())
              .build());
    }
  }

  private void tenant(UUID id, String slug, String name, String plan) {
    jdbc.sql(
            "INSERT INTO tenants (id, slug, name, plan) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING")
        .params(id, slug, name, plan)
        .update();
  }

  private UUID user(String email, String password) {
    jdbc.sql("INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?) ON CONFLICT DO NOTHING")
        .params(UUID.randomUUID(), email, encoder.encode(password))
        .update();
    return jdbc.sql("SELECT id FROM users WHERE lower(email) = lower(?)")
        .param(email)
        .query(UUID.class)
        .single();
  }

  private void member(UUID user, UUID tenant, String role) {
    jdbc.sql(
            "INSERT INTO memberships (user_id, tenant_id, role) VALUES (?, ?, ?) ON CONFLICT DO NOTHING")
        .params(user, tenant, role)
        .update();
  }
}
