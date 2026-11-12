package dev.tenanthub.core.audit;

import dev.tenanthub.core.security.TenantPrincipal;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Clock;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerMapping;

/**
 * Um evento de auditoria por requisição de escrita em /api/**, além de leituras sensíveis
 * (exportação LGPD e a própria trilha). Registra quem (sujeito do token), o quê (método + rota), em
 * qual recurso, o resultado, quando, de onde (IP e user agent, fora da cadeia de hash) e o
 * X-Request-Id do gateway para correlação.
 *
 * <p>Fica depois do TenantContextFilter (o tenant está definido) e antes do
 * ExceptionTranslationFilter: um 403 do {@code @PreAuthorize} passa aqui como exceção e é
 * registrado como DENIED.
 */
public class AuditFilter extends OncePerRequestFilter {

  private static final Logger log = LoggerFactory.getLogger(AuditFilter.class);

  private final AuditLog audit;
  private final Clock clock;

  public AuditFilter(AuditLog audit, Clock clock) {
    this.audit = audit;
    this.clock = clock;
  }

  @Override
  protected boolean shouldNotFilter(HttpServletRequest req) {
    String path = req.getRequestURI();
    boolean sensitiveRead =
        path.startsWith("/api/privacy/") || path.startsWith("/api/audit-events");
    return !path.startsWith("/api/") || ("GET".equals(req.getMethod()) && !sensitiveRead);
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest req, HttpServletResponse res, FilterChain chain)
      throws ServletException, IOException {
    var auth = SecurityContextHolder.getContext().getAuthentication();
    if (auth == null || !(auth.getPrincipal() instanceof TenantPrincipal p)) {
      chain.doFilter(req, res); // não autenticado: 401 na borda, sem tenant para auditar
      return;
    }
    int status = 500;
    try {
      chain.doFilter(req, res);
      status = res.getStatus();
    } catch (AccessDeniedException e) {
      status = 403;
      throw e;
    } finally {
      record(req, p, status);
    }
  }

  private void record(HttpServletRequest req, TenantPrincipal p, int status) {
    String pattern = (String) req.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
    @SuppressWarnings("unchecked")
    var vars =
        (Map<String, String>) req.getAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE);
    String resource = vars == null || vars.isEmpty() ? null : String.join(",", vars.values());
    String outcome =
        status < 400
            ? "SUCCESS"
            : status == 403
                ? "DENIED"
                : status == 404 ? "NOT_FOUND" : status < 500 ? "REJECTED" : "ERROR";
    try {
      audit.append(
          new AuditLog.Entry(
              p.tenantId(),
              clock.instant(),
              p.kind().name(),
              p.subject(),
              req.getMethod() + " " + (pattern != null ? pattern : req.getRequestURI()),
              resource,
              outcome,
              status,
              req.getHeader("X-Request-Id"),
              (String) req.getAttribute(AuditDetail.ATTRIBUTE)),
          clientIp(req),
          req.getHeader("User-Agent"));
    } catch (RuntimeException e) {
      // shortcut: a operação já foi commitada; perder o evento é logado em ERROR. Para garantia
      // total, gravar o evento na mesma transação da operação (outbox), como nos webhooks.
      // só a rota mapeada (template do servidor), nunca a URI crua: CRLF no path forjaria linhas de
      // log
      log.error(
          "falha ao gravar auditoria de {}", pattern == null ? "rota não mapeada" : pattern, e);
    }
  }

  /** O core só é alcançável pelo gateway (P2), que regrava o X-Forwarded-For com o IP real. */
  private static String clientIp(HttpServletRequest req) {
    String xff = req.getHeader("X-Forwarded-For");
    return xff != null && !xff.isBlank() ? xff.split(",")[0].strip() : req.getRemoteAddr();
  }
}
