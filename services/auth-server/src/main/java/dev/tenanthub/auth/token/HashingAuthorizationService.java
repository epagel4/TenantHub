package dev.tenanthub.auth.token;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;

/**
 * Guarda code, access, refresh e id token só como {@code h1:} + SHA-256 (A4): um dump do authdb não
 * entrega tokens utilizáveis. A busca sempre aplica o hash ao valor recebido. Assim, apresentar o
 * próprio hash como token não funciona.
 *
 * <p>SHA-256 sem salt é suficiente aqui: os tokens têm ≥ 256 bits aleatórios, então não há
 * dicionário possível (diferente de senha).
 */
public class HashingAuthorizationService implements OAuth2AuthorizationService {

  private static final String PREFIX = "h1:";

  private final OAuth2AuthorizationService delegate;

  public HashingAuthorizationService(OAuth2AuthorizationService delegate) {
    this.delegate = delegate;
  }

  public static String hash(String token) {
    try {
      byte[] d =
          MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
      return PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(d);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  @Override
  public void save(OAuth2Authorization authorization) {
    delegate.save(hashed(authorization));
  }

  @Override
  public void remove(OAuth2Authorization authorization) {
    delegate.remove(authorization);
  }

  @Override
  public OAuth2Authorization findById(String id) {
    return delegate.findById(id);
  }

  @Override
  public OAuth2Authorization findByToken(String token, OAuth2TokenType tokenType) {
    return delegate.findByToken(hash(token), tokenType);
  }

  /**
   * Valores que já vieram do banco (prefixo h1:) não são re-hasheados. Tokens gerados nunca começam
   * assim.
   */
  private static OAuth2Authorization hashed(OAuth2Authorization a) {
    var b = OAuth2Authorization.from(a);
    replace(
        b,
        a.getToken(OAuth2AuthorizationCode.class),
        v -> new OAuth2AuthorizationCode(v.value(), v.issued(), v.expires()));
    replace(
        b,
        a.getToken(OAuth2RefreshToken.class),
        v -> new OAuth2RefreshToken(v.value(), v.issued(), v.expires()));
    OAuth2Authorization.Token<OAuth2AccessToken> access = a.getToken(OAuth2AccessToken.class);
    if (access != null) {
      OAuth2AccessToken t = access.getToken();
      replace(
          b,
          access,
          v ->
              new OAuth2AccessToken(
                  t.getTokenType(), v.value(), v.issued(), v.expires(), t.getScopes()));
    }
    OAuth2Authorization.Token<OidcIdToken> id = a.getToken(OidcIdToken.class);
    if (id != null) {
      replace(
          b,
          id,
          v -> new OidcIdToken(v.value(), v.issued(), v.expires(), id.getToken().getClaims()));
    }
    return b.build();
  }

  private record Values(String value, java.time.Instant issued, java.time.Instant expires) {}

  private static <T extends OAuth2Token> void replace(
      OAuth2Authorization.Builder b,
      OAuth2Authorization.Token<T> token,
      java.util.function.Function<Values, T> rebuild) {
    if (token == null || token.getToken().getTokenValue().startsWith(PREFIX)) {
      return;
    }
    T t = token.getToken();
    T hashed =
        rebuild.apply(new Values(hash(t.getTokenValue()), t.getIssuedAt(), t.getExpiresAt()));
    b.token(hashed, metadata -> metadata.putAll(token.getMetadata()));
  }
}
