package dev.tenanthub.auth.mfa;

import dev.tenanthub.auth.events.SecurityEvents;
import dev.tenanthub.auth.login.LoginAttempts;
import dev.tenanthub.auth.login.LoginHandlers;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.util.HtmlUtils;

/** Segundo passo do login, entre o formulário de senha e o retorno ao /oauth2/authorize. */
@Controller
class MfaPageController {

  /** Erros seguidos no segundo fator antes de derrubar a sessão parcial. */
  static final int MAX_FAILURES_PER_SESSION = 3;

  private final MfaService mfa;
  private final LoginHandlers handlers;
  private final LoginAttempts attempts;
  private final JdbcClient jdbc;

  MfaPageController(
      MfaService mfa, LoginHandlers handlers, LoginAttempts attempts, JdbcClient jdbc) {
    this.mfa = mfa;
    this.handlers = handlers;
    this.attempts = attempts;
    this.jdbc = jdbc;
  }

  @GetMapping(value = "/mfa", produces = "text/html")
  @ResponseBody
  String page(HttpServletRequest req, @RequestParam(required = false) String error) {
    CsrfToken csrf = (CsrfToken) req.getAttribute(CsrfToken.class.getName());
    return """
        <!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><title>Verificação em duas etapas</title></head>
        <body><main><h1>Verificação em duas etapas</h1>%s
        <form method="post" action="/mfa">
          <label>Código do app autenticador ou código de recuperação
            <input name="code" autocomplete="one-time-code" inputmode="numeric" required autofocus></label>
          <input type="hidden" name="%s" value="%s">
          <button type="submit">Verificar</button>
        </form></main></body></html>
        """
        .formatted(
            error != null ? "<p role=\"alert\">Código inválido.</p>" : "",
            HtmlUtils.htmlEscape(csrf.getParameterName()),
            HtmlUtils.htmlEscape(csrf.getToken()));
  }

  @PostMapping("/mfa")
  void verify(HttpServletRequest req, HttpServletResponse res, @RequestParam String code)
      throws IOException, ServletException {
    var pending = (MfaPendingAuthentication) SecurityContextHolder.getContext().getAuthentication();
    String email = pending.primary().getName();
    UUID user =
        jdbc.sql("SELECT id FROM users WHERE lower(email) = lower(?)")
            .param(email)
            .query(UUID.class)
            .single();
    if (mfa.verify(user, code)) {
      handlers.completeMfa(req, res, pending.primary());
      return;
    }
    attempts.recordFailure(email, SecurityEvents.Type.MFA_FAILURE);
    if (pending.recordFailure() >= MAX_FAILURES_PER_SESSION) {
      req.getSession().invalidate();
      SecurityContextHolder.clearContext();
      res.sendRedirect("/login?error");
      return;
    }
    res.sendRedirect("/mfa?error");
  }
}
