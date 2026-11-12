package dev.tenanthub.auth.mfa;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.util.List;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;

/**
 * Senha conferida, segundo fator pendente. Estende AnonymousAuthenticationToken de propósito: para
 * {@code authenticated()} esta sessão continua anônima, então nenhum endpoint OAuth2 a aceita. Só
 * {@code /mfa} (hasAuthority MFA_PENDING) é alcançável.
 */
public class MfaPendingAuthentication extends AnonymousAuthenticationToken {

  public static final String AUTHORITY = "MFA_PENDING";

  private final Authentication primary;
  private int failures;

  public MfaPendingAuthentication(Authentication primary) {
    super("mfa-pending", primary.getName(), List.of(new SimpleGrantedAuthority(AUTHORITY)));
    this.primary = primary;
  }

  public static boolean isPending(HttpServletRequest request) {
    HttpSession session = request.getSession(false);
    return session != null
        && session.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY)
            instanceof SecurityContext c
        && c.getAuthentication() instanceof MfaPendingAuthentication;
  }

  public Authentication primary() {
    return primary;
  }

  public int recordFailure() {
    return ++failures;
  }
}
