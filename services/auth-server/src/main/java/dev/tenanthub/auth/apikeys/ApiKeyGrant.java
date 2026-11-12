package dev.tenanthub.auth.apikeys;

import dev.tenanthub.auth.apikeys.ApiKeys.ApiKey;
import jakarta.servlet.http.HttpServletRequest;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;

/**
 * Grant {@code urn:tenanthub:params:oauth:grant-type:api-key}: troca uma API key por um access
 * token curto do tenant da chave, com exatamente os escopos dela. Só clientes registrados com este
 * grant (o gateway) podem usá-lo. Assim o core-service continua conhecendo um único emissor.
 */
public final class ApiKeyGrant {

  public static final AuthorizationGrantType TYPE =
      new AuthorizationGrantType("urn:tenanthub:params:oauth:grant-type:api-key");
  static final String PARAM = "api_key";

  private ApiKeyGrant() {}

  static final class Request extends OAuth2AuthorizationGrantAuthenticationToken {
    private final String apiKey;
    private final transient ApiKey verified;

    Request(String apiKey, Authentication client, Map<String, Object> params) {
      this(apiKey, client, params, null);
    }

    private Request(
        String apiKey, Authentication client, Map<String, Object> params, ApiKey verified) {
      super(TYPE, client, params);
      this.apiKey = apiKey;
      this.verified = verified;
    }

    Request verified(ApiKey key) {
      return new Request(apiKey, (Authentication) getPrincipal(), getAdditionalParameters(), key);
    }
  }

  /**
   * A chave já verificada que originou o token (o JwtGenerator só repassa o grant ao customizer).
   */
  public static ApiKey verifiedKey(Authentication grant) {
    return grant instanceof Request r ? r.verified : null;
  }

  public static final class Converter implements AuthenticationConverter {
    @Override
    public Authentication convert(HttpServletRequest request) {
      if (!TYPE.getValue().equals(request.getParameter(OAuth2ParameterNames.GRANT_TYPE))) {
        return null;
      }
      String[] keys = request.getParameterValues(PARAM);
      if (keys == null || keys.length != 1) {
        throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_REQUEST);
      }
      return new Request(keys[0], SecurityContextHolder.getContext().getAuthentication(), Map.of());
    }
  }

  public static final class Provider implements AuthenticationProvider {
    private final ApiKeys keys;
    private final OAuth2TokenGenerator<? extends OAuth2Token> tokens;

    public Provider(ApiKeys keys, OAuth2TokenGenerator<? extends OAuth2Token> tokens) {
      this.keys = keys;
      this.tokens = tokens;
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
      var request = (Request) authentication;
      if (!(request.getPrincipal() instanceof OAuth2ClientAuthenticationToken client)
          || !client.isAuthenticated()) {
        throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
      }
      var registered = client.getRegisteredClient();
      if (registered == null || !registered.getAuthorizationGrantTypes().contains(TYPE)) {
        throw new OAuth2AuthenticationException(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT);
      }
      ApiKey key =
          keys.verify(request.apiKey)
              .orElseThrow(() -> new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT));

      var context =
          DefaultOAuth2TokenContext.builder()
              .registeredClient(registered)
              .principal(
                  new PreAuthenticatedAuthenticationToken("apikey:" + key.id(), null, List.of()))
              .authorizationServerContext(AuthorizationServerContextHolder.getContext())
              .authorizedScopes(new HashSet<>(key.scopes()))
              .tokenType(OAuth2TokenType.ACCESS_TOKEN)
              .authorizationGrantType(TYPE)
              .authorizationGrant(request.verified(key))
              .build();
      OAuth2Token generated = tokens.generate(context);
      if (generated == null) {
        throw new OAuth2AuthenticationException(OAuth2ErrorCodes.SERVER_ERROR);
      }
      // shortcut: token sem OAuth2Authorization persistida (não aparece em introspection/revogação
      // por token); revogar a API key corta novos tokens, e os emitidos expiram em 5 min.
      var access =
          new OAuth2AccessToken(
              OAuth2AccessToken.TokenType.BEARER,
              generated.getTokenValue(),
              generated.getIssuedAt(),
              generated.getExpiresAt(),
              context.getAuthorizedScopes());
      return new OAuth2AccessTokenAuthenticationToken(registered, client, access);
    }

    @Override
    public boolean supports(Class<?> authentication) {
      return Request.class.isAssignableFrom(authentication);
    }
  }
}
