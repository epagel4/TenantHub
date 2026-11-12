package dev.tenanthub.auth.apikeys;

import dev.tenanthub.auth.apikeys.ApiKeys.ApiKey;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Gestão de API keys do tenant do token (ADMIN/OWNER). O segredo aparece só na resposta de criação.
 */
@RestController
@RequestMapping("/api/api-keys")
class ApiKeysController {

  record NewKey(
      @NotBlank @Size(max = 100) String name,
      @NotEmpty @Size(max = 2) List<@NotBlank String> scopes,
      @Positive @Max(365) Integer expiresInDays) {}

  record CreatedKey(ApiKey key, String apiKey) {}

  private final ApiKeys keys;

  ApiKeysController(ApiKeys keys) {
    this.keys = keys;
  }

  @PostMapping
  @ResponseStatus(HttpStatus.CREATED)
  CreatedKey create(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody NewKey in) {
    var created = keys.create(user(jwt), tenant(jwt), in.name(), in.scopes(), in.expiresInDays());
    return new CreatedKey(created.key(), created.secret());
  }

  @GetMapping
  List<ApiKey> list(@AuthenticationPrincipal Jwt jwt) {
    return keys.list(user(jwt), tenant(jwt));
  }

  @DeleteMapping("/{id}")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  void revoke(@AuthenticationPrincipal Jwt jwt, @PathVariable String id) {
    keys.revoke(user(jwt), tenant(jwt), id);
  }

  private static UUID user(Jwt jwt) {
    try {
      return UUID.fromString(jwt.getSubject());
    } catch (IllegalArgumentException e) {
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "only users manage API keys");
    }
  }

  private static UUID tenant(Jwt jwt) {
    return UUID.fromString(jwt.getClaimAsString("tid"));
  }
}
