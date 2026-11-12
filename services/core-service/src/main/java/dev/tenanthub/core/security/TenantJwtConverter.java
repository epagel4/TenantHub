package dev.tenanthub.core.security;

import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.UUID;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * JWT → {@link TenantPrincipal}. Token de usuário traz {@code roles} (papel no tenant {@code tid});
 * token de integração não traz papéis e as permissões vêm dos escopos. Papel ou escopo desconhecido
 * não concede nada.
 */
public class TenantJwtConverter implements Converter<Jwt, AbstractAuthenticationToken> {

  @Override
  public AbstractAuthenticationToken convert(Jwt jwt) {
    UUID tenantId =
        UUID.fromString(jwt.getClaimAsString("tid")); // formato garantido pelo validador
    List<String> roles = jwt.getClaimAsStringList("roles");
    EnumSet<Action> actions = EnumSet.noneOf(Action.class);
    TenantPrincipal.Kind kind;
    if (roles != null) {
      kind = TenantPrincipal.Kind.USER;
      roles.forEach(
          r ->
              Arrays.stream(Role.values())
                  .filter(role -> role.name().equals(r))
                  .forEach(role -> actions.addAll(role.actions())));
    } else {
      kind = TenantPrincipal.Kind.CLIENT;
      List<String> scopes = jwt.getClaimAsStringList("scope");
      if (scopes != null) {
        scopes.forEach(s -> ClientScope.of(s).ifPresent(cs -> actions.addAll(cs.actions())));
      }
    }
    return new TenantAuthentication(
        new TenantPrincipal(tenantId, jwt.getSubject(), kind, actions), jwt);
  }
}
