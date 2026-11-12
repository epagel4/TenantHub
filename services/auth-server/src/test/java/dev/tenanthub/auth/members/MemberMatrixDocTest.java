package dev.tenanthub.auth.members;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.fail;

import dev.tenanthub.auth.members.MembershipPolicies.Change;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * Matriz de membros do README derivada das políticas: cada célula resume em que cenários (alvo,
 * novo papel, quantidade de OWNERs) o motor permite. Regenerar com {@code
 * -Dtenanthub.updateDocs=true}.
 */
class MemberMatrixDocTest {

  static final String START = "<!-- authz-matrix:members:start -->";
  static final String END = "<!-- authz-matrix:members:end -->";

  static final List<TenantRole> TARGETS_FOR_ADD = Arrays.asList((TenantRole) null);
  static final List<TenantRole> ROLES = List.of(TenantRole.values());

  static List<Change> scenarios(TenantRole actor, MemberAction action) {
    var out = new ArrayList<Change>();
    List<TenantRole> targets =
        action == MemberAction.MEMBER_ADD || action == MemberAction.MEMBER_READ
            ? TARGETS_FOR_ADD
            : ROLES;
    List<TenantRole> news =
        action == MemberAction.MEMBER_REMOVE || action == MemberAction.MEMBER_READ
            ? Arrays.asList((TenantRole) null)
            : ROLES;
    for (TenantRole t : targets)
      for (TenantRole n : news)
        for (int owners : List.of(1, 2)) out.add(new Change(actor, t, n, owners));
    return out;
  }

  static String cell(TenantRole actor, MemberAction action) {
    var all = scenarios(actor, action);
    Set<Change> permitted =
        all.stream()
            .filter(c -> MembershipPolicies.decide(action, c).permitted())
            .collect(Collectors.toSet());
    Predicate<TenantRole> basic = r -> r == null || MembershipPolicies.BASIC.contains(r);
    if (permitted.isEmpty()) return "—";
    if (permitted.size() == all.size()) return "✅";
    if (permitted.equals(only(all, c -> !c.leavesNoOwner())))
      return "✅, sem deixar o tenant sem OWNER";
    if (permitted.equals(only(all, c -> basic.test(c.target()) && basic.test(c.newRole()))))
      return "só MEMBER/VIEWER";
    return fail("célula sem descrição: %s × %s → %s", actor, action, permitted);
  }

  private static Set<Change> only(List<Change> all, Predicate<Change> p) {
    return new HashSet<>(all.stream().filter(p).toList());
  }

  static String table() {
    var sb = new StringBuilder("| Ação | Endpoint | ");
    sb.append(Arrays.stream(TenantRole.values()).map(Enum::name).collect(Collectors.joining(" | ")))
        .append(" |\n");
    sb.append("|---|---|").append("---|".repeat(TenantRole.values().length)).append("\n");
    String[] endpoints = {
      "`GET /api/members`",
      "`POST /api/members`",
      "`PUT /api/members/{userId}`",
      "`DELETE /api/members/{userId}`",
      "`GET /api/api-keys`",
      "`POST /api/api-keys`",
      "`DELETE /api/api-keys/{id}`"
    };
    for (MemberAction a : MemberAction.values()) {
      sb.append("| `").append(a.name()).append("` | ").append(endpoints[a.ordinal()]).append(" | ");
      sb.append(
              Arrays.stream(TenantRole.values())
                  .map(r -> cell(r, a))
                  .collect(Collectors.joining(" | ")))
          .append(" |\n");
    }
    return sb.append(
            "\nIntegrações (client_credentials ou API key) não gerenciam membros nem chaves.\n")
        .toString();
  }

  @Test
  void readmeMatrixMatchesThePolicies() throws Exception {
    Path readme = Path.of(System.getProperty("tenanthub.repoRoot"), "README.md");
    String content = Files.readString(readme);
    int s = content.indexOf(START);
    int e = content.indexOf(END);
    assertThat(s).isNotNegative();
    assertThat(e).isGreaterThan(s);
    String expected = "\n" + table();
    if (Boolean.getBoolean("tenanthub.updateDocs")) {
      Files.writeString(
          readme, content.substring(0, s + START.length()) + expected + content.substring(e));
      return;
    }
    assertThat(content.substring(s + START.length(), e)).isEqualTo(expected);
  }
}
