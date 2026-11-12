package dev.tenanthub.core.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Arrays;
import java.util.EnumSet;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Matriz RBAC papel × ação, em tabela. Mudar uma permissão exige mudar esta tabela de propósito.
 * (ABAC refina algumas destas ações: ver {@link AccessPoliciesTest}.)
 */
class RolePermissionsTest {

  @ParameterizedTest(name = "{0}")
  @CsvSource(
      delimiter = '|',
      textBlock =
          """
          # ação            | VIEWER | MEMBER | ADMIN | OWNER | read | write
          PROJECT_READ      | x      | x      | x     | x     | x    | -
          PROJECT_CREATE    | -      | -      | x     | x     | -    | x
          PROJECT_UPDATE    | -      | -      | x     | x     | -    | x
          PROJECT_DELETE    | -      | -      | -     | x     | -    | -
          TASK_READ         | x      | x      | x     | x     | x    | -
          TASK_CREATE       | -      | x      | x     | x     | -    | x
          TASK_UPDATE       | -      | x      | x     | x     | -    | x
          TASK_DELETE       | -      | -      | x     | x     | -    | -
          COMMENT_READ      | x      | x      | x     | x     | x    | -
          COMMENT_CREATE    | -      | x      | x     | x     | -    | x
          COMMENT_UPDATE    | -      | x      | x     | x     | -    | -
          COMMENT_DELETE    | -      | x      | x     | x     | -    | -
          COMMENT_MODERATE  | -      | -      | x     | x     | -    | -
          ATTACHMENT_READ   | x      | x      | x     | x     | x    | -
          ATTACHMENT_CREATE | -      | x      | x     | x     | -    | x
          ATTACHMENT_DELETE | -      | -      | x     | x     | -    | -
          WEBHOOK_READ      | -      | -      | x     | x     | -    | -
          WEBHOOK_MANAGE    | -      | -      | x     | x     | -    | -
          AUDIT_READ        | -      | -      | x     | x     | -    | -
          PRIVACY_EXPORT    | x      | x      | x     | x     | -    | -
          PRIVACY_ERASE     | x      | x      | x     | x     | -    | -
          PRIVACY_ADMIN     | -      | -      | -     | x     | -    | -
          """)
  void grants(
      Action action,
      String viewer,
      String member,
      String admin,
      String owner,
      String read,
      String write) {
    assertThat(Role.VIEWER.actions().contains(action)).isEqualTo(viewer.equals("x"));
    assertThat(Role.MEMBER.actions().contains(action)).isEqualTo(member.equals("x"));
    assertThat(Role.ADMIN.actions().contains(action)).isEqualTo(admin.equals("x"));
    assertThat(Role.OWNER.actions().contains(action)).isEqualTo(owner.equals("x"));
    assertThat(ClientScope.READ.actions().contains(action)).isEqualTo(read.equals("x"));
    assertThat(ClientScope.WRITE.actions().contains(action)).isEqualTo(write.equals("x"));
  }

  @Test
  void tableCoversEveryAction() throws Exception {
    var listed =
        Arrays.stream(
                RolePermissionsTest.class
                    .getDeclaredMethod(
                        "grants",
                        Action.class,
                        String.class,
                        String.class,
                        String.class,
                        String.class,
                        String.class,
                        String.class)
                    .getAnnotation(CsvSource.class)
                    .textBlock()
                    .split("\n"))
            .map(String::strip)
            .filter(l -> !l.isEmpty() && !l.startsWith("#"))
            .map(l -> Action.valueOf(l.split("\\|")[0].strip()))
            .collect(java.util.stream.Collectors.toCollection(() -> EnumSet.noneOf(Action.class)));
    assertThat(listed).isEqualTo(EnumSet.allOf(Action.class));
  }

  @Test
  void eachRoleIncludesTheOneBelowAndIntegrationsNeverDelete() {
    Role[] r = Role.values();
    for (int i = 1; i < r.length; i++) {
      assertThat(r[i].actions()).containsAll(r[i - 1].actions());
    }
    for (ClientScope s : ClientScope.values()) {
      Set<Action> a = s.actions();
      assertThat(a)
          .noneMatch(
              x ->
                  x.name().endsWith("_DELETE")
                      || x == Action.COMMENT_MODERATE
                      || x.name().startsWith("PRIVACY")
                      || x.name().startsWith("WEBHOOK")
                      || x == Action.AUDIT_READ);
    }
  }
}
