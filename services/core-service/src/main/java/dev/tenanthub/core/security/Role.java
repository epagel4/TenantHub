package dev.tenanthub.core.security;

import static dev.tenanthub.core.security.Action.*;

import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/**
 * Papéis por tenant e a matriz RBAC. Cada papel herda tudo do papel abaixo; a matriz inteira está
 * aqui, num único lugar revisável (ver {@code RolePermissionsTest}).
 */
public enum Role {
  VIEWER(
      EnumSet.of(
          PROJECT_READ, TASK_READ, COMMENT_READ, ATTACHMENT_READ, PRIVACY_EXPORT, PRIVACY_ERASE)),
  MEMBER(
      VIEWER,
      EnumSet.of(
          TASK_CREATE,
          TASK_UPDATE,
          COMMENT_CREATE,
          COMMENT_UPDATE,
          COMMENT_DELETE,
          ATTACHMENT_CREATE)),
  ADMIN(
      MEMBER,
      EnumSet.of(
          PROJECT_CREATE,
          PROJECT_UPDATE,
          TASK_DELETE,
          ATTACHMENT_DELETE,
          COMMENT_MODERATE,
          WEBHOOK_READ,
          WEBHOOK_MANAGE,
          AUDIT_READ)),
  OWNER(ADMIN, EnumSet.of(PROJECT_DELETE, PRIVACY_ADMIN));

  private final Set<Action> actions;

  Role(Set<Action> own) {
    this.actions = Collections.unmodifiableSet(own);
  }

  Role(Role parent, Set<Action> own) {
    EnumSet<Action> all = EnumSet.copyOf(parent.actions);
    all.addAll(own);
    this.actions = Collections.unmodifiableSet(all);
  }

  public Set<Action> actions() {
    return actions;
  }
}
