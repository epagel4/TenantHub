package dev.tenanthub.core.web;

import dev.tenanthub.core.security.CoreProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Set;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/** Limite de corpo (D-02): acima do limite → 413, antes de qualquer parsing ou autenticação. */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
class PayloadLimitFilter extends OncePerRequestFilter {

  private static final Set<String> WITH_BODY = Set.of("POST", "PUT", "PATCH");

  private final long maxBytes;

  PayloadLimitFilter(CoreProperties props) {
    this.maxBytes = props.maxBodyBytes();
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest req, HttpServletResponse res, FilterChain chain)
      throws ServletException, IOException {
    if (WITH_BODY.contains(req.getMethod())) {
      long length = req.getContentLengthLong();
      // shortcut: corpo sem Content-Length (chunked) é recusado em vez de contado byte a byte;
      // trocar por um InputStream com limite se algum cliente legítimo precisar de chunked.
      if (length < 0) {
        res.sendError(HttpServletResponse.SC_LENGTH_REQUIRED);
        return;
      }
      if (length > maxBytes) {
        res.sendError(HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE);
        return;
      }
    }
    chain.doFilter(req, res);
  }
}
