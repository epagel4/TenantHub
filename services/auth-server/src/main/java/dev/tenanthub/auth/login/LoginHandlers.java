package dev.tenanthub.auth.login;

import dev.tenanthub.auth.events.SecurityEvents;
import dev.tenanthub.auth.mfa.MfaPendingAuthentication;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.stereotype.Component;

/**
 * Pós-senha: conta falhas, decide se pede o segundo fator e mantém a mesma resposta para todo erro.
 */
@Component
public class LoginHandlers {

  /** Mensagem única para senha errada, usuário inexistente e conta bloqueada (I-11). */
  public static final String GENERIC_ERROR =
      "Credenciais inválidas ou conta temporariamente bloqueada.";

  public static final SecurityContextRepository CONTEXTS =
      new HttpSessionSecurityContextRepository();

  private final LoginAttempts attempts;
  private final JdbcClient jdbc;
  private final SavedRequestAwareAuthenticationSuccessHandler resume =
      new SavedRequestAwareAuthenticationSuccessHandler();

  public LoginHandlers(LoginAttempts attempts, JdbcClient jdbc) {
    this.attempts = attempts;
    this.jdbc = jdbc;
  }

  public AuthenticationSuccessHandler success() {
    return (req, res, auth) -> {
      boolean mfa =
          jdbc.sql("SELECT mfa_enabled FROM users WHERE lower(email) = lower(?)")
              .param(auth.getName())
              .query(Boolean.class)
              .single();
      if (!mfa) {
        attempts.recordSuccess(auth.getName());
        resume.onAuthenticationSuccess(req, res, auth);
        return;
      }
      // Senha conferida, mas a sessão ainda é "anônima" até o TOTP: não autoriza /oauth2/authorize.
      var context = SecurityContextHolder.createEmptyContext();
      context.setAuthentication(new MfaPendingAuthentication(auth));
      SecurityContextHolder.setContext(context);
      CONTEXTS.saveContext(context, req, res);
      res.sendRedirect("/mfa");
    };
  }

  public AuthenticationFailureHandler failure() {
    var generic = new SimpleUrlAuthenticationFailureHandler("/login?error");
    return (HttpServletRequest req, HttpServletResponse res, AuthenticationException e) -> {
      if (!(e
          instanceof LockedException)) { // durante o bloqueio não acumula (nem estende) o contador
        attempts.recordFailure(req.getParameter("username"), SecurityEvents.Type.LOGIN_FAILURE);
      }
      generic.onAuthenticationFailure(req, res, new BadCredentialsException(GENERIC_ERROR));
    };
  }

  /** Concluído o segundo fator: restaura a autenticação completa e segue para o authorize salvo. */
  public void completeMfa(HttpServletRequest req, HttpServletResponse res, Authentication primary)
      throws IOException, jakarta.servlet.ServletException {
    req.changeSessionId(); // segundo ponto de elevação de privilégio da sessão (S-11)
    var context = SecurityContextHolder.createEmptyContext();
    context.setAuthentication(primary);
    SecurityContextHolder.setContext(context);
    CONTEXTS.saveContext(context, req, res);
    attempts.recordSuccess(primary.getName());
    resume.onAuthenticationSuccess(req, res, primary);
  }
}
