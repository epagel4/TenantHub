package dev.tenanthub.core.security;

import static dev.tenanthub.core.security.Action.COMMENT_DELETE;
import static dev.tenanthub.core.security.Action.COMMENT_MODERATE;
import static dev.tenanthub.core.security.Action.COMMENT_UPDATE;
import static dev.tenanthub.core.security.Action.PRIVACY_ADMIN;
import static dev.tenanthub.core.security.Action.PRIVACY_ERASE;

import dev.tenanthub.core.audit.AuditDetail;
import dev.tenanthub.policy.Decision;
import dev.tenanthub.policy.Policy;
import dev.tenanthub.policy.PolicyEngine;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

/**
 * Regras ABAC do core-service, todas declaradas aqui. RBAC decide se o papel pode a ação; estas
 * regras refinam por atributo do recurso (autor, idade) e do sujeito. Tempo sempre do servidor
 * (E-05).
 */
@Component
public class AccessPolicies {

  public static final Duration EDIT_WINDOW = Duration.ofHours(24);

  /** Atributos de um recurso com autor: hoje comentários; serve para qualquer recurso com dono. */
  public record ResourceAccess(
      TenantPrincipal subject, String ownerId, Instant createdAt, Instant now) {

    boolean byOwner() {
      return subject.kind() == TenantPrincipal.Kind.USER && subject.subject().equals(ownerId);
    }

    boolean withinEditWindow() {
      return Duration.between(createdAt, now).compareTo(EDIT_WINDOW) < 0;
    }
  }

  public static final PolicyEngine<ResourceAccess> ENGINE =
      new PolicyEngine<>(
          List.of(
              new Policy<>(
                  "autor, < 24 h", COMMENT_UPDATE, a -> a.byOwner() && a.withinEditWindow()),
              new Policy<>(
                  "autor, < 24 h", COMMENT_DELETE, a -> a.byOwner() && a.withinEditWindow()),
              new Policy<>(
                  "moderação",
                  COMMENT_DELETE,
                  a -> a.subject().actions().contains(COMMENT_MODERATE)),
              // LGPD: "ownerId" é o titular alvo do pedido
              new Policy<>("só o titular", PRIVACY_ERASE, ResourceAccess::byOwner),
              new Policy<>(
                  "OWNER (atende titulares)",
                  PRIVACY_ERASE,
                  a -> a.subject().actions().contains(PRIVACY_ADMIN))));

  private final Clock clock;

  public AccessPolicies(Clock clock) {
    this.clock = clock;
  }

  /**
   * Lança 403 com o motivo se a regra não permitir. Chamar depois de carregar o recurso (404
   * antes).
   */
  public void require(TenantPrincipal p, Action action, String ownerId, Instant createdAt) {
    Decision d =
        ENGINE.decide(
            p.actions().contains(action),
            action,
            new ResourceAccess(p, ownerId, createdAt, clock.instant()));
    if (!d.permitted()) {
      AuditDetail.set(d.reason());
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, d.reason());
    }
  }
}
