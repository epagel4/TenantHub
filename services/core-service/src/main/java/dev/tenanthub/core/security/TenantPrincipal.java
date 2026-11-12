package dev.tenanthub.core.security;

import java.util.Set;
import java.util.UUID;

/**
 * Quem está chamando, já resolvido a partir do JWT validado. É a única fonte de tenant do serviço:
 * nada de header, path ou corpo (S-07).
 *
 * @param subject UUID do usuário ou client_id da integração
 */
public record TenantPrincipal(UUID tenantId, String subject, Kind kind, Set<Action> actions) {

  public enum Kind {
    USER,
    CLIENT
  }
}
