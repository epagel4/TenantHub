package dev.tenanthub.auth.members;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;

import dev.tenanthub.auth.IntegrationTest;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.crypto.password.PasswordEncoder;

/** API de membros ponta a ponta com tokens reais deste auth-server (E-01, E-02, I-04). */
class MembersApiIT extends IntegrationTest {

  @Autowired PasswordEncoder encoder;

  /** Tenant novo por teste com os papéis pedidos; devolve email → id. */
  private Map<String, UUID> tenant(String slug, Map<String, String> roles) {
    UUID tenant = UUID.randomUUID();
    jdbc.sql("INSERT INTO tenants (id, slug, name, plan) VALUES (?, ?, ?, 'PRO')")
        .params(tenant, slug, slug)
        .update();
    var ids = new java.util.HashMap<String, UUID>();
    roles.forEach(
        (email, role) -> {
          UUID u = UUID.randomUUID();
          jdbc.sql("INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?)")
              .params(u, email, encoder.encode(PASSWORD))
              .update();
          jdbc.sql("INSERT INTO memberships (user_id, tenant_id, role) VALUES (?, ?, ?)")
              .params(u, tenant, role)
              .update();
          ids.put(email, u);
        });
    ids.put("tenant", tenant);
    return ids;
  }

  private static String slug() {
    return "t-" + UUID.randomUUID().toString().substring(0, 8);
  }

  private String token(String email, String slug) throws Exception {
    return userTokens(email, slug).get("access_token").asText();
  }

  private MockHttpServletResponse call(
      org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder req,
      String token,
      String json)
      throws Exception {
    req.header("Authorization", "Bearer " + token);
    if (json != null) {
      req.contentType(MediaType.APPLICATION_JSON).content(json);
    }
    return mvc.perform(req).andReturn().getResponse();
  }

  @Test
  void membersSeeOnlyTheirTenant() throws Exception {
    var r = call(get("/api/members"), token("bob@acme.test", "acme"), null);
    assertThat(r.getStatus()).isEqualTo(200);
    assertThat(r.getContentAsString())
        .contains("alice@acme.test", "bob@acme.test")
        .doesNotContain("carol@globex.test");
  }

  @Test
  void adminAddsMembersButCannotGrantAdmin() throws Exception {
    String s = slug();
    tenant(s, Map.of("o-" + s + "@t.test", "OWNER", "a-" + s + "@t.test", "ADMIN"));
    tenant(slug(), Map.of("new-" + s + "@t.test", "VIEWER")); // usuário existe em outro tenant
    String admin = token("a-" + s + "@t.test", s);

    assertThat(
            call(
                    post("/api/members"),
                    admin,
                    "{\"email\":\"new-" + s + "@t.test\",\"role\":\"MEMBER\"}")
                .getStatus())
        .isEqualTo(201);
    var denied =
        call(post("/api/members"), admin, "{\"email\":\"carol@globex.test\",\"role\":\"ADMIN\"}");
    assertThat(denied.getStatus()).isEqualTo(403);
    assertThat(denied.getContentAsString()).contains("ADMIN, só MEMBER/VIEWER");
    assertThat(
            call(
                    post("/api/members"),
                    admin,
                    "{\"email\":\"new-" + s + "@t.test\",\"role\":\"VIEWER\"}")
                .getStatus())
        .isEqualTo(409);
    assertThat(
            call(post("/api/members"), admin, "{\"email\":\"ghost@t.test\",\"role\":\"VIEWER\"}")
                .getStatus())
        .isEqualTo(422);
  }

  @Test
  void memberCannotManageMembers() throws Exception {
    var r =
        call(
            post("/api/members"),
            token("bob@acme.test", "acme"),
            "{\"email\":\"carol@globex.test\",\"role\":\"VIEWER\"}");
    assertThat(r.getStatus()).isEqualTo(403);
  }

  @Test
  void lastOwnerCanNeitherBeDemotedNorRemoved() throws Exception {
    String s = slug();
    var ids = tenant(s, Map.of("o-" + s + "@t.test", "OWNER"));
    String owner = token("o-" + s + "@t.test", s);
    UUID self = ids.get("o-" + s + "@t.test");

    var demote = call(put("/api/members/" + self), owner, "{\"role\":\"ADMIN\"}");
    assertThat(demote.getStatus()).isEqualTo(403);
    assertThat(demote.getContentAsString()).contains("sem deixar o tenant sem OWNER");
    assertThat(call(delete("/api/members/" + self), owner, null).getStatus()).isEqualTo(403);
  }

  @Test
  void twoOwnersDemotingEachOtherConcurrentlyLeaveExactlyOneOwner() throws Exception {
    for (int round = 0; round < 5; round++) {
      String s = slug();
      var ids = tenant(s, Map.of("a-" + s + "@t.test", "OWNER", "b-" + s + "@t.test", "OWNER"));
      String a = token("a-" + s + "@t.test", s);
      String b = token("b-" + s + "@t.test", s);
      List<Callable<Integer>> race = new ArrayList<>();
      race.add(
          () ->
              call(put("/api/members/" + ids.get("b-" + s + "@t.test")), a, "{\"role\":\"MEMBER\"}")
                  .getStatus());
      race.add(
          () ->
              call(put("/api/members/" + ids.get("a-" + s + "@t.test")), b, "{\"role\":\"MEMBER\"}")
                  .getStatus());
      List<Integer> statuses = new ArrayList<>();
      try (var pool = Executors.newFixedThreadPool(2)) {
        for (var f : pool.invokeAll(race)) {
          statuses.add(f.get());
        }
      }
      assertThat(statuses).containsExactlyInAnyOrder(204, 403);
      assertThat(
              jdbc.sql("SELECT count(*) FROM memberships WHERE tenant_id = ? AND role = 'OWNER'")
                  .param(ids.get("tenant"))
                  .query(Integer.class)
                  .single())
          .isEqualTo(1);
    }
  }

  @Test
  void otherTenantsMemberLooksMissing() throws Exception {
    UUID alice = userId("alice@acme.test");
    String carol = token("carol@globex.test", "globex");
    assertThat(call(put("/api/members/" + alice), carol, "{\"role\":\"VIEWER\"}").getStatus())
        .isEqualTo(404);
    assertThat(call(delete("/api/members/" + alice), carol, null).getStatus()).isEqualTo(404);
    assertThat(
            call(put("/api/members/" + UUID.randomUUID()), carol, "{\"role\":\"VIEWER\"}")
                .getStatus())
        .isEqualTo(404);
  }

  @Test
  void removedMemberCannotRefreshAnymore() throws Exception {
    String s = slug();
    var ids = tenant(s, Map.of("o-" + s + "@t.test", "OWNER", "m-" + s + "@t.test", "MEMBER"));
    String memberRefresh = userTokens("m-" + s + "@t.test", s).get("refresh_token").asText();

    assertThat(
            call(
                    delete("/api/members/" + ids.get("m-" + s + "@t.test")),
                    token("o-" + s + "@t.test", s),
                    null)
                .getStatus())
        .isEqualTo(204);

    var refreshed = refresh(memberRefresh);
    assertThat(refreshed.getStatus()).isEqualTo(400);
    assertThat(error(refreshed)).isEqualTo("invalid_grant");
  }

  @Test
  void integrationsAndAnonymousCannotManageMembers() throws Exception {
    String m2m =
        body(mvc.perform(
                    post("/oauth2/token")
                        .with(httpBasic(M2M, M2M_SECRET))
                        .param("grant_type", "client_credentials")
                        .param("scope", "projects:write"))
                .andReturn()
                .getResponse())
            .get("access_token")
            .asText();
    assertThat(call(get("/api/members"), m2m, null).getStatus()).isEqualTo(403);
    assertThat(mvc.perform(get("/api/members")).andReturn().getResponse().getStatus())
        .isEqualTo(401);
  }
}
