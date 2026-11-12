package dev.tenanthub.core.tenancy;

import dev.tenanthub.core.security.TenantPrincipal;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.UUID;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/** Barreira 1: o tenant da requisição é o {@code tid} do JWT já validado, e nada mais. */
public class TenantContextFilter extends OncePerRequestFilter {

  @Override
  protected void doFilterInternal(
      HttpServletRequest req, HttpServletResponse res, FilterChain chain)
      throws ServletException, IOException {
    var auth = SecurityContextHolder.getContext().getAuthentication();
    UUID tenant =
        auth != null && auth.getPrincipal() instanceof TenantPrincipal p ? p.tenantId() : null;
    try (var scope = TenantContext.enter(tenant)) {
      chain.doFilter(req, res);
    }
  }
}
