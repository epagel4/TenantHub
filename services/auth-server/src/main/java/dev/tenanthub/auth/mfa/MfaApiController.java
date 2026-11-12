package dev.tenanthub.auth.mfa;

import dev.tenanthub.auth.events.SecurityEvents;
import dev.tenanthub.auth.login.LoginAttempts;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Cadastro e remoção do MFA pelo próprio usuário. Um access token roubado não basta: iniciar o
 * cadastro exige a senha, e desativar exige senha e um código válido. Errar a senha aqui conta para
 * o bloqueio da conta.
 */
@RestController
@RequestMapping("/api/me/mfa")
class MfaApiController {

  record PasswordConfirmation(@NotBlank @Size(max = 200) String password) {}

  record Activation(@NotBlank @Size(max = 32) String code) {}

  record Disable(
      @NotBlank @Size(max = 200) String password, @NotBlank @Size(max = 32) String code) {}

  record RecoveryCodes(List<String> recoveryCodes) {}

  private final MfaService mfa;
  private final JdbcClient jdbc;
  private final PasswordEncoder encoder;
  private final LoginAttempts attempts;

  MfaApiController(
      MfaService mfa, JdbcClient jdbc, PasswordEncoder encoder, LoginAttempts attempts) {
    this.mfa = mfa;
    this.jdbc = jdbc;
    this.encoder = encoder;
    this.attempts = attempts;
  }

  @PostMapping("/enrollment")
  MfaService.Enrollment start(
      @AuthenticationPrincipal Jwt jwt, @Valid @RequestBody PasswordConfirmation in) {
    UUID user = user(jwt);
    confirmPassword(user, in.password());
    return mfa.startEnrollment(user);
  }

  @PostMapping("/activation")
  RecoveryCodes activate(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody Activation in) {
    return new RecoveryCodes(mfa.activate(user(jwt), in.code()));
  }

  @DeleteMapping
  @ResponseStatus(HttpStatus.NO_CONTENT)
  void disable(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody Disable in) {
    UUID user = user(jwt);
    confirmPassword(user, in.password());
    mfa.disable(user, in.code());
  }

  private void confirmPassword(UUID user, String password) {
    var row =
        jdbc.sql("SELECT email, password_hash FROM users WHERE id = ? AND enabled")
            .param(user)
            .query((rs, i) -> new String[] {rs.getString(1), rs.getString(2)})
            .optional()
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.FORBIDDEN));
    if (!encoder.matches(password, row[1])) {
      attempts.recordFailure(row[0], SecurityEvents.Type.LOGIN_FAILURE);
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "password confirmation failed");
    }
  }

  private static UUID user(Jwt jwt) {
    try {
      return UUID.fromString(jwt.getSubject());
    } catch (IllegalArgumentException e) {
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "only users have MFA");
    }
  }
}
