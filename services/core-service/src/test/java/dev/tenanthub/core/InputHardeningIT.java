package dev.tenanthub.core;

import static dev.tenanthub.core.TestTokens.ACME;
import static dev.tenanthub.core.TestTokens.GLOBEX;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.tenanthub.core.project.Project;
import dev.tenanthub.core.project.ProjectRepository;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;

/** Mass assignment, validação, limites e respostas de erro (T-01, D-02, I-04, I-05). */
class InputHardeningIT extends IntegrationTest {

  @Autowired ProjectRepository projects;

  private final String owner = TestTokens.user(ACME, "OWNER");

  @Test
  void unknownFieldsSuchAsTenantIdAreRejected() throws Exception {
    long before = as(ACME, () -> projects.count());
    long globexBefore = as(GLOBEX, () -> projects.count());
    mvc.perform(
            post("/api/projects")
                .header("Authorization", bearer(owner))
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    "{\"name\":\"x\",\"tenantId\":\"" + GLOBEX + "\",\"createdBy\":\"someone\"}"))
        .andExpect(status().isBadRequest())
        .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));
    assertThat(as(ACME, () -> projects.count())).isEqualTo(before);
    assertThat(as(GLOBEX, () -> projects.count())).isEqualTo(globexBefore);
  }

  @Test
  void serverControlledFieldsComeFromTheToken() throws Exception {
    mvc.perform(
            post("/api/projects")
                .header("Authorization", bearer(TestTokens.user(ACME, "OWNER", "alice")))
                .header("X-Tenant-Id", GLOBEX.toString())
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\":\"from-token\"}"))
        .andExpect(status().isCreated())
        .andExpect(jsonPath("$.createdBy").value("alice"));
    assertThat(as(ACME, () -> projects.findAll()))
        .filteredOn(p -> p.getName().equals("from-token"))
        .hasSize(1);
    assertThat(as(GLOBEX, () -> projects.findAll()))
        .noneMatch(p -> p.getName().equals("from-token"));
  }

  @Test
  void beanValidationFailuresAreProblemDetails() throws Exception {
    mvc.perform(
            post("/api/projects")
                .header("Authorization", bearer(owner))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\":\"" + "x".repeat(121) + "\"}"))
        .andExpect(status().isBadRequest())
        .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));
  }

  @Test
  void oversizedAndLengthlessBodiesAreRefused() throws Exception {
    mvc.perform(
            post("/api/projects")
                .header("Authorization", bearer(owner))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\":\"" + "x".repeat(70_000) + "\"}"))
        .andExpect(status().isPayloadTooLarge());
    mvc.perform(post("/api/projects").header("Authorization", bearer(owner)))
        .andExpect(status().isLengthRequired());
  }

  @Test
  void pageSizeIsCapped() throws Exception {
    mvc.perform(
            get("/api/projects")
                .queryParam("size", "100000")
                .header("Authorization", bearer(owner)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.page.size").value(100));
  }

  @Test
  void otherTenantsResourceLooksExactlyLikeAMissingOne() throws Exception {
    var acmeProject =
        as(ACME, () -> projects.save(new Project("secret", null, "seed", Instant.now())));
    String globexOwner = TestTokens.user(GLOBEX, "OWNER");

    var foreign =
        mvc.perform(
                get("/api/projects/" + acmeProject.getId())
                    .header("Authorization", bearer(globexOwner)))
            .andExpect(status().isNotFound())
            .andReturn()
            .getResponse()
            .getContentAsString();
    var missing =
        mvc.perform(
                get("/api/projects/" + java.util.UUID.randomUUID())
                    .header("Authorization", bearer(globexOwner)))
            .andExpect(status().isNotFound())
            .andReturn()
            .getResponse()
            .getContentAsString();
    assertThat(foreign.replace(acmeProject.getId().toString(), "ID"))
        .isEqualTo(missing.replaceAll("[0-9a-f-]{36}", "ID"));
  }

  @Test
  void malformedIdIsA400WithoutInternals() throws Exception {
    String body =
        mvc.perform(get("/api/projects/not-a-uuid").header("Authorization", bearer(owner)))
            .andExpect(status().isBadRequest())
            .andReturn()
            .getResponse()
            .getContentAsString();
    assertThat(body).doesNotContain("Exception", "at dev.", "java.");
  }

  @Test
  void responsesAreNotCacheableAndCreateNoSession() throws Exception {
    mvc.perform(get("/api/projects").header("Authorization", bearer(owner)))
        .andExpect(header().string("X-Content-Type-Options", "nosniff"))
        .andExpect(
            header().string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")))
        .andExpect(header().doesNotExist("Set-Cookie"));
  }

  @Test
  void unmappedPathsAreDeniedEvenWithAValidToken() throws Exception {
    mvc.perform(get("/internal/anything").header("Authorization", bearer(owner)))
        .andExpect(status().isForbidden());
  }
}
