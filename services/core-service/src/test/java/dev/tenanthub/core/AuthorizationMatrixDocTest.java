package dev.tenanthub.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.fail;

import dev.tenanthub.core.security.AccessPolicies;
import dev.tenanthub.core.security.AccessPolicies.ResourceAccess;
import dev.tenanthub.core.security.Action;
import dev.tenanthub.core.security.ClientScope;
import dev.tenanthub.core.security.Role;
import dev.tenanthub.core.security.TenantPrincipal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * A matriz de autorização do README é derivada do código: linhas = ações, endpoints = ApiCatalog,
 * células = motor (RBAC + ABAC) avaliado nos cenários autor/outro × recente/antigo.
 *
 * <p>Falha se o README divergir. Para regenerar: {@code ./gradlew :services:core-service:test
 * --tests '*AuthorizationMatrixDocTest' -Dtenanthub.updateDocs=true}.
 */
class AuthorizationMatrixDocTest {

  static final String START = "<!-- authz-matrix:core:start -->";
  static final String END = "<!-- authz-matrix:core:end -->";
  private static final Instant NOW = Instant.parse("2026-01-01T12:00:00Z");

  record Column(String title, Set<Action> actions, TenantPrincipal.Kind kind) {}

  static List<Column> columns() {
    var cols = new java.util.ArrayList<Column>();
    for (Role r : Role.values()) {
      cols.add(new Column(r.name(), r.actions(), TenantPrincipal.Kind.USER));
    }
    cols.add(
        new Column(
            "Integração `projects:read`", ClientScope.READ.actions(), TenantPrincipal.Kind.CLIENT));
    cols.add(
        new Column(
            "Integração `projects:write`",
            ClientScope.WRITE.actions(),
            TenantPrincipal.Kind.CLIENT));
    return cols;
  }

  static String cell(Column c, Action action) {
    var subject = new TenantPrincipal(UUID.randomUUID(), "me", c.kind(), c.actions());
    Map<String, Boolean> scenarios = new LinkedHashMap<>();
    for (String owner : List.of("me", "other")) {
      for (Duration age : List.of(Duration.ofHours(1), Duration.ofHours(25))) {
        var access = new ResourceAccess(subject, owner, NOW.minus(age), NOW);
        scenarios.put(
            owner + "/" + age.toHours() + "h",
            AccessPolicies.ENGINE.decide(c.actions().contains(action), action, access).permitted());
      }
    }
    long permitted = scenarios.values().stream().filter(b -> b).count();
    if (permitted == 4) return "✅";
    if (permitted == 0) return "—";
    if (permitted == 1 && scenarios.get("me/1h")) return "autor, < 24 h";
    if (permitted == 2 && scenarios.get("me/1h") && scenarios.get("me/25h")) return "só o titular";
    return fail("célula sem descrição para %s × %s: %s", c.title(), action, scenarios);
  }

  static String table() {
    var cols = columns();
    var sb = new StringBuilder();
    sb.append("| Ação | Endpoints | ")
        .append(cols.stream().map(Column::title).collect(Collectors.joining(" | ")))
        .append(" |\n");
    sb.append("|---|---|").append("---|".repeat(cols.size())).append("\n");
    for (Action a : Action.values()) {
      String endpoints =
          ApiCatalog.ENDPOINTS.stream()
              .filter(e -> e.action() == a)
              .map(e -> "`" + e.method() + " " + e.path() + "`")
              .collect(Collectors.joining("<br>"));
      sb.append("| `")
          .append(a.name())
          .append("` | ")
          .append(endpoints.isEmpty() ? "(atributo de política)" : endpoints)
          .append(" | ");
      sb.append(cols.stream().map(c -> cell(c, a)).collect(Collectors.joining(" | ")))
          .append(" |\n");
    }
    return sb.toString();
  }

  @Test
  void readmeMatrixMatchesTheCode() throws Exception {
    Path readme = Path.of(System.getProperty("tenanthub.repoRoot"), "README.md");
    String content = Files.readString(readme);
    int s = content.indexOf(START);
    int e = content.indexOf(END);
    assertThat(s).as("marcadores da matriz no README").isNotNegative();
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
