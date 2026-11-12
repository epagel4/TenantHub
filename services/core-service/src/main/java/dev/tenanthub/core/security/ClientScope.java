package dev.tenanthub.core.security;

import static dev.tenanthub.core.security.Action.*;

import java.util.EnumSet;
import java.util.Optional;
import java.util.Set;

/**
 * Escopos de integrações M2M (client_credentials). Nenhum escopo concede exclusão: integrações não
 * apagam dados (E-03).
 */
public enum ClientScope {
  READ("projects:read", EnumSet.of(PROJECT_READ, TASK_READ, COMMENT_READ, ATTACHMENT_READ)),
  WRITE(
      "projects:write",
      EnumSet.of(
          PROJECT_CREATE,
          PROJECT_UPDATE,
          TASK_CREATE,
          TASK_UPDATE,
          COMMENT_CREATE,
          ATTACHMENT_CREATE));

  private final String value;
  private final Set<Action> actions;

  ClientScope(String value, Set<Action> actions) {
    this.value = value;
    this.actions = actions;
  }

  public Set<Action> actions() {
    return actions;
  }

  public static Optional<ClientScope> of(String value) {
    for (ClientScope s : values()) {
      if (s.value.equals(value)) {
        return Optional.of(s);
      }
    }
    return Optional.empty();
  }
}
