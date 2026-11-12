package dev.tenanthub.auth.token;

import dev.tenanthub.auth.events.SecurityEvents;
import java.sql.Timestamp;
import java.time.Clock;
import java.util.Optional;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken;

/**
 * Detecção de reuso de refresh token (S-04, critério de aceite). Envolve o provider padrão de
 * refresh do SAS.
 *
 * <ul>
 *   <li>refresh bem-sucedido: o hash do token consumido entra em {@code refresh_token_history} (PK
 *       = compare-and-set). Se outro request já o consumiu, é reuso concorrente;
 *   <li>token desconhecido cujo hash está no histórico: alguém guardou um token já rotacionado.
 * </ul>
 *
 * Nos dois casos a família (a autorização inteira: refresh atual, access token e id token
 * registrados) é removida e o evento {@code TOKEN_REUSE_DETECTED} é gravado. Access tokens JWT já
 * emitidos continuam válidos até expirar (5 min, R-RES-03).
 */
public class RefreshTokenReuseDetector implements AuthenticationProvider {

  private final AuthenticationProvider delegate;
  private final OAuth2AuthorizationService authorizations;
  private final JdbcClient jdbc;
  private final SecurityEvents events;
  private final Clock clock;

  public RefreshTokenReuseDetector(
      AuthenticationProvider delegate,
      OAuth2AuthorizationService authorizations,
      JdbcClient jdbc,
      SecurityEvents events,
      Clock clock) {
    this.delegate = delegate;
    this.authorizations = authorizations;
    this.jdbc = jdbc;
    this.events = events;
    this.clock = clock;
  }

  @Override
  public Authentication authenticate(Authentication authentication) {
    var request = (OAuth2RefreshTokenAuthenticationToken) authentication;
    String hash = HashingAuthorizationService.hash(request.getRefreshToken());
    OAuth2Authorization current =
        authorizations.findByToken(request.getRefreshToken(), OAuth2TokenType.REFRESH_TOKEN);

    if (current == null) {
      familyOf(hash)
          .ifPresent(family -> revoke(family, "refresh token reapresentado após rotação"));
      return delegate.authenticate(authentication); // invalid_grant
    }

    Authentication result = delegate.authenticate(authentication);
    try {
      jdbc.sql(
              "INSERT INTO refresh_token_history (token_hash, authorization_id, consumed_at) VALUES (?, ?, ?)")
          .params(hash, current.getId(), Timestamp.from(clock.instant()))
          .update();
    } catch (DuplicateKeyException concurrentUse) {
      revoke(current.getId(), "mesmo refresh token usado em paralelo");
      throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT));
    }
    return result;
  }

  @Override
  public boolean supports(Class<?> authentication) {
    return delegate.supports(authentication);
  }

  private Optional<String> familyOf(String hash) {
    return jdbc.sql("SELECT authorization_id FROM refresh_token_history WHERE token_hash = ?")
        .param(hash)
        .query(String.class)
        .optional();
  }

  private void revoke(String authorizationId, String detail) {
    OAuth2Authorization family = authorizations.findById(authorizationId);
    if (family != null) {
      authorizations.remove(family);
    }
    events.record(
        SecurityEvents.Type.TOKEN_REUSE_DETECTED,
        null,
        family == null ? null : family.getRegisteredClientId(),
        detail
            + " (família "
            + authorizationId
            + (family == null ? " já revogada)" : " revogada)"));
  }
}
