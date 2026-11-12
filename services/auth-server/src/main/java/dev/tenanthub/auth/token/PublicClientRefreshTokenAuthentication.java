package dev.tenanthub.auth.token;

import jakarta.servlet.http.HttpServletRequest;
import java.util.HashMap;
import java.util.Map;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.authentication.AuthenticationConverter;

/**
 * Permite {@code grant_type=refresh_token} para o cliente público (SPA), que não tem segredo.
 *
 * <p>O Spring Authorization Server não emite refresh token para clientes públicos e não tem como
 * autenticá-los no refresh (o {@code PublicClientAuthenticationProvider} exige {@code
 * code_verifier}). O OAuth 2.0 Security BCP (RFC 9700 §4.14.2) aceita refresh token em cliente
 * público desde que haja rotação e detecção de reuso — por isso o cliente SPA usa {@code
 * reuseRefreshTokens=false}, e a revogação da família no reuso entra na Fase 6 (ameaça S-04). O
 * vínculo token ↔ cliente continua sendo verificado pelo {@code
 * OAuth2RefreshTokenAuthenticationProvider}.
 */
public final class PublicClientRefreshTokenAuthentication {

  private PublicClientRefreshTokenAuthentication() {}

  /**
   * Converte só refresh sem segredo e sem header Authorization; o resto segue para os conversores
   * padrão.
   */
  public static final class Converter implements AuthenticationConverter {
    @Override
    public Authentication convert(HttpServletRequest request) {
      if (!"POST".equals(request.getMethod())
          || !AuthorizationGrantType.REFRESH_TOKEN
              .getValue()
              .equals(request.getParameter(OAuth2ParameterNames.GRANT_TYPE))
          || request.getHeader(HttpHeaders.AUTHORIZATION) != null
          || request.getParameter(OAuth2ParameterNames.CLIENT_SECRET) != null) {
        return null;
      }
      String[] clientId = request.getParameterValues(OAuth2ParameterNames.CLIENT_ID);
      if (clientId == null || clientId.length != 1 || clientId[0].isBlank()) {
        return null;
      }
      Map<String, Object> params = new HashMap<>();
      request.getParameterMap().forEach((k, v) -> params.put(k, v.length == 1 ? v[0] : v));
      params.remove(OAuth2ParameterNames.CLIENT_ID);
      return new OAuth2ClientAuthenticationToken(
          clientId[0], ClientAuthenticationMethod.NONE, null, params);
    }
  }

  public static final class Provider implements AuthenticationProvider {
    private final RegisteredClientRepository clients;

    public Provider(RegisteredClientRepository clients) {
      this.clients = clients;
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
      var token = (OAuth2ClientAuthenticationToken) authentication;
      if (!ClientAuthenticationMethod.NONE.equals(token.getClientAuthenticationMethod())
          || !AuthorizationGrantType.REFRESH_TOKEN
              .getValue()
              .equals(token.getAdditionalParameters().get(OAuth2ParameterNames.GRANT_TYPE))) {
        return null; // não é refresh de cliente público: deixa o PublicClientAuthenticationProvider
        // decidir
      }
      RegisteredClient client = clients.findByClientId(token.getPrincipal().toString());
      if (client == null
          || !client.getClientAuthenticationMethods().contains(ClientAuthenticationMethod.NONE)
          || !client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.REFRESH_TOKEN)) {
        throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
      }
      return new OAuth2ClientAuthenticationToken(client, ClientAuthenticationMethod.NONE, null);
    }

    @Override
    public boolean supports(Class<?> authentication) {
      return OAuth2ClientAuthenticationToken.class.isAssignableFrom(authentication);
    }
  }
}
