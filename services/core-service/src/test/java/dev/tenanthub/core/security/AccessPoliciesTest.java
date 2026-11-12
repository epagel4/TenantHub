package dev.tenanthub.core.security;

import static org.assertj.core.api.Assertions.assertThat;

import dev.tenanthub.core.security.AccessPolicies.ResourceAccess;
import java.time.Duration;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Tabela ABAC: papel × ação × relação com o recurso × idade do recurso. As idades testadas são as
 * bordas da janela: 23:59:59 ainda edita, 24:00:00 já não.
 */
class AccessPoliciesTest {

  private static final Instant NOW = Instant.parse("2026-11-12T12:00:00Z");

  @ParameterizedTest(name = "{0} {1} comentário de {2} com {3} → {4}")
  @CsvSource(
      delimiter = '|',
      textBlock =
          """
          # quem      | ação           | autor  | idade      | decisão
          VIEWER      | COMMENT_UPDATE | self   | PT1M       | DENY
          VIEWER      | COMMENT_DELETE | self   | PT1M       | DENY
          MEMBER      | COMMENT_UPDATE | self   | PT23H59M59S| PERMIT
          MEMBER      | COMMENT_UPDATE | self   | PT24H      | DENY
          MEMBER      | COMMENT_UPDATE | other  | PT1M       | DENY
          MEMBER      | COMMENT_DELETE | self   | PT23H59M59S| PERMIT
          MEMBER      | COMMENT_DELETE | self   | PT24H      | DENY
          MEMBER      | COMMENT_DELETE | other  | PT1M       | DENY
          ADMIN       | COMMENT_UPDATE | self   | PT1M       | PERMIT
          ADMIN       | COMMENT_UPDATE | self   | PT24H      | DENY
          ADMIN       | COMMENT_UPDATE | other  | PT1M       | DENY
          ADMIN       | COMMENT_DELETE | other  | PT1M       | PERMIT
          ADMIN       | COMMENT_DELETE | other  | P30D       | PERMIT
          OWNER       | COMMENT_UPDATE | other  | PT1M       | DENY
          OWNER       | COMMENT_UPDATE | self   | PT24H      | DENY
          OWNER       | COMMENT_DELETE | other  | P30D       | PERMIT
          CLIENT      | COMMENT_UPDATE | self   | PT1M       | DENY
          CLIENT      | COMMENT_DELETE | self   | PT1M       | DENY
          MEMBER      | COMMENT_READ   | other  | P30D       | PERMIT
          MEMBER      | TASK_UPDATE    | other  | P30D       | PERMIT
          VIEWER      | TASK_UPDATE    | self   | PT1M       | DENY
          VIEWER      | PRIVACY_ERASE  | self   | PT1M       | PERMIT
          MEMBER      | PRIVACY_ERASE  | other  | PT1M       | DENY
          ADMIN       | PRIVACY_ERASE  | other  | PT1M       | DENY
          OWNER       | PRIVACY_ERASE  | other  | P30D       | PERMIT
          CLIENT      | PRIVACY_ERASE  | self   | PT1M       | DENY
          """)
  void decides(String who, Action action, String author, Duration age, String expected) {
    Set<Action> actions =
        who.equals("CLIENT") ? ClientScope.WRITE.actions() : Role.valueOf(who).actions();
    var kind = who.equals("CLIENT") ? TenantPrincipal.Kind.CLIENT : TenantPrincipal.Kind.USER;
    var subject = new TenantPrincipal(UUID.randomUUID(), "me", kind, actions);
    var access =
        new ResourceAccess(
            subject, author.equals("self") ? "me" : "someone-else", NOW.minus(age), NOW);

    var decision = AccessPolicies.ENGINE.decide(actions.contains(action), action, access);

    assertThat(decision.permitted()).as(decision.reason()).isEqualTo(expected.equals("PERMIT"));
  }
}
