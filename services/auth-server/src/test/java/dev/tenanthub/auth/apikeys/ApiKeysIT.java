package dev.tenanthub.auth.apikeys;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.fasterxml.jackson.databind.JsonNode;
import dev.tenanthub.auth.IntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;

/** API keys: criação, armazenamento só como hash, exchange pelo gateway, revogação (S-05, E-03). */
class ApiKeysIT extends IntegrationTest {

  static final String GATEWAY = "tenanthub-gateway";
  static final String GATEWAY_SECRET = "gw-test-secret";

  private MockHttpServletResponse api(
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

  private String owner() throws Exception {
    return userTokens("alice@acme.test", "acme").get("access_token").asText();
  }

  private JsonNode create(String token, String scopes) throws Exception {
    var r = api(post("/api/api-keys"), token, "{\"name\":\"ci\",\"scopes\":" + scopes + "}");
    assertThat(r.getStatus()).as(r.getContentAsString()).isEqualTo(201);
    return body(r);
  }

  private MockHttpServletResponse exchange(String client, String secret, String apiKey)
      throws Exception {
    return mvc.perform(
            post("/oauth2/token")
                .with(httpBasic(client, secret))
                .param("grant_type", ApiKeyGrant.TYPE.getValue())
                .param("api_key", apiKey))
        .andReturn()
        .getResponse();
  }

  @Test
  void createdKeyHasAnIdentifiablePrefixAndOnlyItsHashIsStored() throws Exception {
    var created = create(owner(), "[\"projects:read\"]");
    String key = created.get("apiKey").asText();
    String id = created.at("/key/id").asText();
    assertThat(key).matches("th_live_[a-z2-7]{12}_[a-z2-7]{52}").startsWith("th_live_" + id + "_");

    String stored =
        jdbc.sql("SELECT secret_hash FROM api_keys WHERE id = ?")
            .param(id)
            .query(String.class)
            .single();
    assertThat(stored).startsWith("{argon2}").doesNotContain(key.substring(21));
    assertThat(api(get("/api/api-keys"), owner(), null).getContentAsString())
        .contains(id)
        .doesNotContain(key.substring(21));
  }

  @Test
  void gatewayExchangesAKeyForATenantScopedToken() throws Exception {
    var created = create(owner(), "[\"projects:read\",\"projects:write\"]");
    var response = exchange(GATEWAY, GATEWAY_SECRET, created.get("apiKey").asText());
    assertThat(response.getStatus()).as(response.getContentAsString()).isEqualTo(200);

    var claims = verify(body(response).get("access_token").asText());
    assertThat(claims.getSubject()).isEqualTo("apikey:" + created.at("/key/id").asText());
    assertThat(claims.getStringClaim("tid")).isEqualTo(ACME.toString());
    assertThat(claims.getStringClaim("plan")).isEqualTo("PRO");
    assertThat(claims.getAudience()).containsExactly("tenanthub-api");
    assertThat(claims.getStringListClaim("scope"))
        .containsExactlyInAnyOrder("projects:read", "projects:write");
    assertThat(claims.getClaim("roles")).isNull();
    assertThat(
            jdbc.sql("SELECT last_used_at FROM api_keys WHERE id = ?")
                .param(created.at("/key/id").asText())
                .query(java.sql.Timestamp.class)
                .single())
        .isNotNull();
  }

  @Test
  void revokedExpiredTamperedOrMalformedKeysAreRefused() throws Exception {
    String token = owner();
    String revoked = create(token, "[\"projects:read\"]").get("apiKey").asText();
    assertThat(api(delete("/api/api-keys/" + revoked.substring(8, 20)), token, null).getStatus())
        .isEqualTo(204);

    var expired = create(token, "[\"projects:read\"]");
    jdbc.sql("UPDATE api_keys SET expires_at = now() - interval '1 second' WHERE id = ?")
        .param(expired.at("/key/id").asText())
        .update();

    String valid = create(token, "[\"projects:read\"]").get("apiKey").asText();
    String tampered = valid.substring(0, valid.length() - 1) + (valid.endsWith("a") ? "b" : "a");

    for (String key :
        new String[] {revoked, expired.get("apiKey").asText(), tampered, "th_live_x", "nonsense"}) {
      var r = exchange(GATEWAY, GATEWAY_SECRET, key);
      assertThat(r.getStatus()).as(key).isEqualTo(400);
      assertThat(error(r)).isEqualTo("invalid_grant");
    }
    assertThat(exchange(GATEWAY, GATEWAY_SECRET, valid).getStatus()).isEqualTo(200);
  }

  @Test
  void onlyTheGatewayClientMayUseTheGrant() throws Exception {
    String key = create(owner(), "[\"projects:read\"]").get("apiKey").asText();
    var r = exchange(M2M, M2M_SECRET, key);
    assertThat(r.getStatus()).isEqualTo(400);
    assertThat(error(r)).isEqualTo("unauthorized_client");
    assertThat(exchange(GATEWAY, "wrong", key).getStatus()).isEqualTo(401);
  }

  @Test
  void onlyAdminsManageKeysAndScopesAreLimited() throws Exception {
    String member = userTokens("bob@acme.test", "acme").get("access_token").asText();
    assertThat(
            api(post("/api/api-keys"), member, "{\"name\":\"x\",\"scopes\":[\"projects:read\"]}")
                .getStatus())
        .isEqualTo(403);
    assertThat(api(get("/api/api-keys"), member, null).getStatus()).isEqualTo(403);
    assertThat(
            api(post("/api/api-keys"), owner(), "{\"name\":\"x\",\"scopes\":[\"admin\"]}")
                .getStatus())
        .isEqualTo(400);
  }

  @Test
  void anotherTenantCannotRevokeTheKey() throws Exception {
    String id = create(owner(), "[\"projects:read\"]").at("/key/id").asText();
    String carol = userTokens("carol@globex.test", "globex").get("access_token").asText();
    assertThat(api(delete("/api/api-keys/" + id), carol, null).getStatus()).isEqualTo(404);
    assertThat(
            jdbc.sql("SELECT revoked_at FROM api_keys WHERE id = ?")
                .param(id)
                .query(java.sql.Timestamp.class)
                .optional())
        .isEmpty();
  }
}
