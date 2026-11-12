package dev.tenanthub.auth.members;

import static dev.tenanthub.auth.members.MemberAction.*;

import java.util.EnumSet;
import java.util.Set;

/**
 * RBAC da gestão de membros. Os detalhes (quem pode conceder qual papel) ficam em
 * MembershipPolicies.
 */
public enum TenantRole {
  OWNER(EnumSet.allOf(MemberAction.class)),
  ADMIN(EnumSet.allOf(MemberAction.class)),
  MEMBER(EnumSet.of(MEMBER_READ)),
  VIEWER(EnumSet.of(MEMBER_READ));

  private final Set<MemberAction> grants;

  TenantRole(Set<MemberAction> grants) {
    this.grants = grants;
  }

  public boolean grants(MemberAction action) {
    return grants.contains(action);
  }
}
