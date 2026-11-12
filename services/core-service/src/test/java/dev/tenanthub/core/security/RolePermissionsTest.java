package dev.tenanthub.core.security;

import static dev.tenanthub.core.security.Action.*;
import static org.assertj.core.api.Assertions.assertThat;

import java.util.Arrays;
import java.util.EnumSet;
import org.junit.jupiter.api.Test;

/** Fixa a matriz RBAC; qualquer mudança de permissão precisa mudar este teste de propósito. */
class RolePermissionsTest {

  @Test
  void matrixIsExactlyTheDocumentedOne() {
    assertThat(Role.VIEWER.actions())
        .containsExactlyInAnyOrder(PROJECT_READ, TASK_READ, COMMENT_READ);
    assertThat(Role.MEMBER.actions())
        .containsExactlyInAnyOrder(
            PROJECT_READ, TASK_READ, COMMENT_READ, TASK_CREATE, TASK_UPDATE, COMMENT_CREATE);
    assertThat(Role.ADMIN.actions())
        .containsExactlyInAnyOrder(
            PROJECT_READ,
            TASK_READ,
            COMMENT_READ,
            TASK_CREATE,
            TASK_UPDATE,
            COMMENT_CREATE,
            PROJECT_CREATE,
            PROJECT_UPDATE,
            TASK_DELETE);
    assertThat(Role.OWNER.actions()).isEqualTo(EnumSet.allOf(Action.class));
  }

  @Test
  void eachRoleIncludesTheOneBelow() {
    Role[] r = Role.values();
    for (int i = 1; i < r.length; i++) {
      assertThat(r[i].actions()).containsAll(r[i - 1].actions());
    }
  }

  @Test
  void integrationsCanNeverDelete() {
    Arrays.stream(ClientScope.values())
        .forEach(s -> assertThat(s.actions()).noneMatch(a -> a.name().endsWith("_DELETE")));
  }
}
