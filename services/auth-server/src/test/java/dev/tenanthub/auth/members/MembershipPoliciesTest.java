package dev.tenanthub.auth.members;

import static org.assertj.core.api.Assertions.assertThat;

import dev.tenanthub.auth.members.MembershipPolicies.Change;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Tabela papel × ação × alvo × novo papel × quantidade de OWNERs. "-" = sem valor. */
class MembershipPoliciesTest {

  @ParameterizedTest(name = "{0} {1} {2}→{3} (owners={4}) → {5}")
  @CsvSource(
      delimiter = '|',
      nullValues = "-",
      textBlock =
          """
          # quem   | ação               | alvo   | novo   | owners | decisão
          VIEWER   | MEMBER_READ        | -      | -      | 1      | PERMIT
          MEMBER   | MEMBER_ADD         | -      | VIEWER | 1      | DENY
          ADMIN    | MEMBER_ADD         | -      | MEMBER | 1      | PERMIT
          ADMIN    | MEMBER_ADD         | -      | VIEWER | 1      | PERMIT
          ADMIN    | MEMBER_ADD         | -      | ADMIN  | 1      | DENY
          ADMIN    | MEMBER_ADD         | -      | OWNER  | 1      | DENY
          OWNER    | MEMBER_ADD         | -      | OWNER  | 1      | PERMIT
          ADMIN    | MEMBER_UPDATE_ROLE | MEMBER | VIEWER | 1      | PERMIT
          ADMIN    | MEMBER_UPDATE_ROLE | VIEWER | ADMIN  | 1      | DENY
          ADMIN    | MEMBER_UPDATE_ROLE | ADMIN  | MEMBER | 1      | DENY
          ADMIN    | MEMBER_UPDATE_ROLE | OWNER  | MEMBER | 2      | DENY
          OWNER    | MEMBER_UPDATE_ROLE | MEMBER | ADMIN  | 1      | PERMIT
          OWNER    | MEMBER_UPDATE_ROLE | OWNER  | ADMIN  | 1      | DENY
          OWNER    | MEMBER_UPDATE_ROLE | OWNER  | ADMIN  | 2      | PERMIT
          OWNER    | MEMBER_UPDATE_ROLE | OWNER  | OWNER  | 1      | PERMIT
          MEMBER   | MEMBER_UPDATE_ROLE | VIEWER | MEMBER | 1      | DENY
          ADMIN    | MEMBER_REMOVE      | VIEWER | -      | 1      | PERMIT
          ADMIN    | MEMBER_REMOVE      | ADMIN  | -      | 1      | DENY
          OWNER    | MEMBER_REMOVE      | ADMIN  | -      | 1      | PERMIT
          OWNER    | MEMBER_REMOVE      | OWNER  | -      | 1      | DENY
          OWNER    | MEMBER_REMOVE      | OWNER  | -      | 2      | PERMIT
          -        | MEMBER_READ        | -      | -      | 1      | DENY
          """)
  void decides(
      TenantRole actor,
      MemberAction action,
      TenantRole target,
      TenantRole newRole,
      int owners,
      String expected) {
    var decision = MembershipPolicies.decide(action, new Change(actor, target, newRole, owners));
    assertThat(decision.permitted()).as(decision.reason()).isEqualTo(expected.equals("PERMIT"));
  }
}
