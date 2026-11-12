package dev.tenanthub.core.tenancy;

import static dev.tenanthub.core.TestTokens.ACME;
import static dev.tenanthub.core.TestTokens.GLOBEX;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.tenanthub.core.Fixtures;
import dev.tenanthub.core.IntegrationTest;
import dev.tenanthub.core.TestTokens;
import dev.tenanthub.core.project.ProjectRepository;
import java.time.Duration;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.task.AsyncTaskExecutor;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Propagação de tenant para @Async e consumidores, sem herança entre usos da mesma thread (I-02).
 */
class AsyncPropagationIT extends IntegrationTest {

  @Autowired Fixtures fixtures;
  @Autowired ProjectRepository projects;
  @Autowired JdbcTemplate jdbc;

  @Autowired
  @Qualifier("applicationTaskExecutor")
  AsyncTaskExecutor executor;

  @Test
  void asyncWorkSeesExactlyTheSubmittersTenant() throws Exception {
    for (int i = 0; i < 40; i++) {
      UUID tenant =
          switch (i % 3) {
            case 0 -> ACME;
            case 1 -> GLOBEX;
            default -> null;
          };
      var seen = TenantContext.callAs(tenant, () -> executor.submit(TenantContext::current));
      assertThat(seen.get()).isEqualTo(Optional.ofNullable(tenant));
    }
  }

  @Test
  void asyncWorkWithoutTenantReadsNothing() throws Exception {
    fixtures.create(ACME);
    var count =
        executor.submit(() -> jdbc.queryForObject("SELECT count(*) FROM projects", Integer.class));
    assertThat(count.get()).isZero();
  }

  @Test
  void activityConsumerRunsInTheEventsTenant() throws Exception {
    var acme = fixtures.create(ACME);
    var globex = fixtures.create(GLOBEX);

    mvc.perform(
            post("/api/projects/" + acme.project() + "/tasks")
                .header("Authorization", bearer(TestTokens.user(ACME, "MEMBER")))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"title\":\"nova\"}"))
        .andExpect(status().isCreated());

    await()
        .atMost(Duration.ofSeconds(5))
        .until(
            () ->
                as(ACME, () -> projects.findById(acme.project()).orElseThrow().getLastActivityAt())
                    != null);
    assertThat(
            as(GLOBEX, () -> projects.findById(globex.project()).orElseThrow().getLastActivityAt()))
        .isNull();
  }
}
