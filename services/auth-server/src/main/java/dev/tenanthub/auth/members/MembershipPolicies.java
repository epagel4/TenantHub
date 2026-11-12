package dev.tenanthub.auth.members;

import static dev.tenanthub.auth.members.MemberAction.*;
import static dev.tenanthub.auth.members.TenantRole.*;

import dev.tenanthub.policy.Decision;
import dev.tenanthub.policy.Policy;
import dev.tenanthub.policy.PolicyEngine;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * Regras de gestão de membros (E-01): ADMIN só mexe em MEMBER/VIEWER e não concede papel acima
 * disso; OWNER faz tudo, desde que o tenant nunca fique sem OWNER.
 */
public final class MembershipPolicies {

  static final Set<TenantRole> BASIC = EnumSet.of(MEMBER, VIEWER);

  /**
   * @param target papel atual do alvo ({@code null} ao adicionar)
   * @param newRole papel pedido ({@code null} ao remover)
   * @param owners quantos OWNER o tenant tem agora (lido com lock)
   */
  public record Change(TenantRole actor, TenantRole target, TenantRole newRole, int owners) {
    boolean leavesNoOwner() {
      return target == OWNER && newRole != OWNER && owners <= 1;
    }
  }

  public static final PolicyEngine<Change> ENGINE =
      new PolicyEngine<>(
          List.of(
              new Policy<>("OWNER", MEMBER_ADD, c -> c.actor() == OWNER),
              new Policy<>(
                  "ADMIN, só MEMBER/VIEWER",
                  MEMBER_ADD,
                  c -> c.actor() == ADMIN && BASIC.contains(c.newRole())),
              new Policy<>(
                  "OWNER, sem deixar o tenant sem OWNER",
                  MEMBER_UPDATE_ROLE,
                  c -> c.actor() == OWNER && !c.leavesNoOwner()),
              new Policy<>(
                  "ADMIN, só MEMBER/VIEWER",
                  MEMBER_UPDATE_ROLE,
                  c ->
                      c.actor() == ADMIN
                          && BASIC.contains(c.target())
                          && BASIC.contains(c.newRole())),
              new Policy<>(
                  "OWNER, sem deixar o tenant sem OWNER",
                  MEMBER_REMOVE,
                  c -> c.actor() == OWNER && !c.leavesNoOwner()),
              new Policy<>(
                  "ADMIN, só MEMBER/VIEWER",
                  MEMBER_REMOVE,
                  c -> c.actor() == ADMIN && BASIC.contains(c.target()))));

  private MembershipPolicies() {}

  public static Decision decide(MemberAction action, Change change) {
    return ENGINE.decide(change.actor() != null && change.actor().grants(action), action, change);
  }
}
