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
    var viewer = EnumSet.of(PROJECT_READ, TASK_READ, COMMENT_READ, ATTACHMENT_READ);
    var member = EnumSet.copyOf(viewer);
    member.addAll(EnumSet.of(TASK_CREATE, TASK_UPDATE, COMMENT_CREATE, ATTACHMENT_CREATE));
    var admin = EnumSet.copyOf(member);
    admin.addAll(EnumSet.of(PROJECT_CREATE, PROJECT_UPDATE, TASK_DELETE, ATTACHMENT_DELETE));

    assertThat(Role.VIEWER.actions()).isEqualTo(viewer);
    assertThat(Role.MEMBER.actions()).isEqualTo(member);
    assertThat(Role.ADMIN.actions()).isEqualTo(admin);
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
