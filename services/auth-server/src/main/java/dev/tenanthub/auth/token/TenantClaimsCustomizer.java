package dev.tenanthub.auth.token;

import dev.tenanthub.auth.apikeys.ApiKeyGrant;
import dev.tenanthub.auth.apikeys.ApiKeys.ApiKey;
import dev.tenanthub.auth.config.AuthProperties;
import dev.tenanthub.auth.tenancy.TenancyRepository;
import dev.tenanthub.auth.tenancy.TenancyRepository.Membership;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;

/**
 * Claims de tenant. Um access token vale para um único tenant (decisão Q1 do threat model):
 *
 * <ul>
 *   <li>usuário: tenant pedido no parâmetro {@code tenant} do /oauth2/authorize; o pertencimento é
 *       conferido de novo a cada refresh, então membro removido deixa de renovar;
 *   <li>cliente M2M: tenant fixo na configuração do cliente.
 * </ul>
 *
 * <p>{@code sub} é o UUID do usuário, não o e-mail (token sem PII além do necessário).
 */
@Component
public class TenantClaimsCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {

  public static final String TENANT_PARAM = "tenant";
  public static final String CLIENT_TENANT_SETTING = "settings.client.tenanthub.tenant-id";

  private final TenancyRepository tenancy;
  private final String audience;

  public TenantClaimsCustomizer(TenancyRepository tenancy, AuthProperties props) {
    this.tenancy = tenancy;
    this.audience = props.audience();
  }

  @Override
  public void customize(JwtEncodingContext ctx) {
    boolean accessToken = OAuth2TokenType.ACCESS_TOKEN.equals(ctx.getTokenType());
    boolean idToken = OidcParameterNames.ID_TOKEN.equals(ctx.getTokenType().getValue());
    if (!accessToken && !idToken) {
      return;
    }
    var claims = ctx.getClaims();

    if (ApiKeyGrant.TYPE.equals(ctx.getAuthorizationGrantType())) {
      ApiKey key = ApiKeyGrant.verifiedKey(ctx.getAuthorizationGrant());
      var tenant =
          tenancy
              .findTenant(key.tenantId())
              .orElseThrow(() -> error(OAuth2ErrorCodes.INVALID_GRANT, "tenant not found"));
      claims
          .subject("apikey:" + key.id())
          .audience(audienceList())
          .claim("tid", tenant.id().toString())
          .claim("plan", tenant.plan());
      return;
    }

    if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(ctx.getAuthorizationGrantType())) {
      String tenantId =
          ctx.getRegisteredClient().getClientSettings().getSetting(CLIENT_TENANT_SETTING);
      var tenant =
          (tenantId == null ? null : tenancy.findTenant(UUID.fromString(tenantId)).orElse(null));
      if (tenant == null) {
        throw error(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT, "client is not bound to a tenant");
      }
      claims
          .audience(audienceList())
          .claim("tid", tenant.id().toString())
          .claim("plan", tenant.plan());
      return;
    }

    OAuth2AuthorizationRequest request =
        ctx.getAuthorization().getAttribute(OAuth2AuthorizationRequest.class.getName());
    String slug =
        request == null ? null : (String) request.getAdditionalParameters().get(TENANT_PARAM);
    Membership m =
        tenancy
            .resolveMembership(ctx.getPrincipal().getName(), slug)
            .orElseThrow(
                () ->
                    error(
                        OAuth2ErrorCodes.INVALID_GRANT, "no membership for the requested tenant"));

    claims.subject(m.userId().toString());
    if (accessToken) {
      claims
          .audience(audienceList())
          .claim("tid", m.tenantId().toString())
          .claim("plan", m.plan())
          .claim("roles", new ArrayList<>(List.of(m.role())));
    }
  }

  // As claims são persistidas pelo JdbcOAuth2AuthorizationService com Jackson em allowlist,
  // que aceita ArrayList mas não as listas imutáveis de List.of.
  private List<String> audienceList() {
    return new ArrayList<>(List.of(audience));
  }

  private static OAuth2AuthenticationException error(String code, String description) {
    return new OAuth2AuthenticationException(new OAuth2Error(code, description, null));
  }
}
