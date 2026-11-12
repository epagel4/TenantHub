package dev.tenanthub.core.security;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

public class TenantAuthentication extends AbstractAuthenticationToken {

  private final TenantPrincipal principal;
  private final Jwt jwt;

  public TenantAuthentication(TenantPrincipal principal, Jwt jwt) {
    super(principal.actions().stream().map(a -> new SimpleGrantedAuthority(a.name())).toList());
    this.principal = principal;
    this.jwt = jwt;
    setAuthenticated(true);
  }

  @Override
  public TenantPrincipal getPrincipal() {
    return principal;
  }

  @Override
  public Jwt getCredentials() {
    return jwt;
  }

  @Override
  public String getName() {
    return principal.subject();
  }
}
