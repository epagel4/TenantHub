package dev.tenanthub.core.web;

import dev.tenanthub.core.security.Action;
import dev.tenanthub.core.security.TenantPrincipal;
import java.util.Set;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
class MeController {

  record Me(UUID tenantId, String subject, TenantPrincipal.Kind kind, Set<Action> permissions) {}

  /** O que o token atual permite; a SPA usa para esconder ações não permitidas. */
  @GetMapping("/api/me")
  @PreAuthorize("isAuthenticated()")
  Me me(@AuthenticationPrincipal TenantPrincipal p) {
    return new Me(p.tenantId(), p.subject(), p.kind(), p.actions());
  }
}
