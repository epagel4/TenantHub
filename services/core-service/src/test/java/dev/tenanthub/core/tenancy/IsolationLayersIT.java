package dev.tenanthub.core.tenancy;

import static dev.tenanthub.core.TestTokens.ACME;
import static dev.tenanthub.core.TestTokens.GLOBEX;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import dev.tenanthub.core.Fixtures;
import dev.tenanthub.core.IntegrationTest;
import dev.tenanthub.core.TestTokens;
import dev.tenanthub.core.project.ProjectRepository;
import java.util.ArrayList;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Cada barreira sozinha segura o isolamento (I-01, I-02, I-03): um bug em uma delas não vaza dados.
 */
class IsolationLayersIT extends IntegrationTest {

  @Autowired Fixtures fixtures;
  @Autowired JdbcTemplate jdbc;
  @Autowired ProjectRepository projects;
  @Autowired TransactionTemplate tx;

  private int countProject(UUID id) {
    return jdbc.queryForObject("SELECT count(*) FROM projects WHERE id = ?", Integer.class, id);
  }

  @Test
  void rowLevelSecurityAloneHidesOtherTenantsRowsFromRawSql() {
    var acme = fixtures.create(ACME);
    assertThat(as(ACME, () -> countProject(acme.project()))).isEqualTo(1);
    assertThat(as(GLOBEX, () -> countProject(acme.project()))).isZero();
    // sem tenant (job mal escrito, consumidor sem contexto): nada
    assertThat(jdbc.queryForObject("SELECT count(*) FROM projects", Integer.class)).isZero();
  }

  @Test
  void rowLevelSecurityRejectsWritesIntoAnotherTenant() {
    var acme = fixtures.create(ACME);
    as(
        GLOBEX,
        () -> {
          assertThatThrownBy(
                  () ->
                      jdbc.update(
                          "INSERT INTO projects (id, tenant_id, name, created_by, created_at, version)"
                              + " VALUES (?, ?, 'x', 'x', now(), 0)",
                          UUID.randomUUID(),
                          ACME))
              .rootCause()
              .hasMessageContaining("row-level security");
          assertThat(jdbc.update("UPDATE projects SET name = 'pwned' WHERE id = ?", acme.project()))
              .isZero();
          assertThat(jdbc.update("DELETE FROM projects WHERE id = ?", acme.project())).isZero();
          return null;
        });
    assertThat(as(ACME, () -> projects.findById(acme.project()).orElseThrow().getName()))
        .isEqualTo(acme.marker());
  }

  @Test
  void hibernateFilterAloneHidesOtherTenantsRows() {
    var acme = fixtures.create(ACME);
    as(
        GLOBEX,
        () ->
            tx.execute(
                s -> {
                  // simula o RLS "errado": a conexão passa a enxergar o ACME
                  jdbc.queryForObject(
                      "SELECT set_config('app.tenant_id', ?, true)", String.class, ACME.toString());
                  assertThat(countProject(acme.project()))
                      .as("RLS liberado para ACME")
                      .isEqualTo(1);
                  // mas a sessão Hibernate é do GLOBEX: o filtro @TenantId barra até load por chave
                  assertThat(projects.findById(acme.project())).isEmpty();
                  assertThat(projects.existsById(acme.project())).isFalse();
                  assertThat(projects.findAll()).noneMatch(p -> p.getId().equals(acme.project()));
                  return null;
                }));
  }

  @Test
  void applicationRoleCannotBypassRowLevelSecurity() {
    var role =
        jdbc.queryForMap(
            "SELECT current_user AS name, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user");
    assertThat(role)
        .containsEntry("name", "tenanthub_app")
        .containsEntry("rolsuper", false)
        .containsEntry("rolbypassrls", false);
    assertThat(
            jdbc.queryForList(
                "SELECT tableowner FROM pg_tables WHERE schemaname = 'public'", String.class))
        .isNotEmpty()
        .doesNotContain("tenanthub_app");
    assertThatThrownBy(() -> jdbc.queryForList("SELECT * FROM flyway_schema_history"))
        .rootCause()
        .hasMessageContaining("permission denied");
  }

  @Test
  void everyTableHasForcedRowLevelSecurityAndAPolicy() {
    String tables =
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
            + " WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname <> 'flyway_schema_history'";
    assertThat(jdbc.queryForList(tables, String.class)).hasSizeGreaterThanOrEqualTo(4);
    assertThat(
            jdbc.queryForList(
                tables + " AND NOT (c.relrowsecurity AND c.relforcerowsecurity)", String.class))
        .as("tabelas sem RLS forçado")
        .isEmpty();
    assertThat(
            jdbc.queryForList(
                tables
                    + " AND NOT EXISTS (SELECT 1 FROM pg_policies p WHERE p.tablename = c.relname)",
                String.class))
        .as("tabelas sem política")
        .isEmpty();
  }

  @Test
  void pooledConnectionsNeverCarryAPreviousTenant() {
    String setting = "SELECT current_setting('app.tenant_id', true)";
    for (int i = 0; i < 10; i++) {
      UUID t = i % 2 == 0 ? ACME : GLOBEX;
      assertThat(as(t, () -> jdbc.queryForObject(setting, String.class))).isEqualTo(t.toString());
      assertThat(jdbc.queryForObject(setting, String.class)).isEmpty();
    }
  }

  @Test
  void concurrentRequestsFromDifferentTenantsNeverSeeEachOther() throws Exception {
    var acme = fixtures.create(ACME);
    var globex = fixtures.create(GLOBEX);
    String acmeToken = TestTokens.user(ACME, "VIEWER");
    String globexToken = TestTokens.user(GLOBEX, "VIEWER");

    var work = new ArrayList<Callable<Void>>();
    for (int i = 0; i < 60; i++) {
      boolean isAcme = i % 2 == 0;
      var own = isAcme ? acme : globex;
      var other = isAcme ? globex : acme;
      String token = isAcme ? acmeToken : globexToken;
      work.add(
          () -> {
            var mine =
                mvc.perform(
                        get("/api/projects/" + own.project())
                            .header("Authorization", bearer(token)))
                    .andReturn()
                    .getResponse();
            assertThat(mine.getStatus()).isEqualTo(200);
            assertThat(mine.getContentAsString())
                .contains(own.marker())
                .doesNotContain(other.marker());
            var theirs =
                mvc.perform(
                        get("/api/projects/" + other.project())
                            .header("Authorization", bearer(token)))
                    .andReturn()
                    .getResponse();
            assertThat(theirs.getStatus()).isEqualTo(404);
            return null;
          });
    }
    try (var pool = Executors.newFixedThreadPool(6)) {
      for (var f : pool.invokeAll(work)) {
        f.get();
      }
    }
  }
}
