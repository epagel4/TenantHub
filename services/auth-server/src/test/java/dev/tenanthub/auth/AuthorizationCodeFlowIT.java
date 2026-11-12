package dev.tenanthub.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import com.nimbusds.jwt.SignedJWT;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;

/** Authorization Code + PKCE (ameaças S-02, S-03, E-02, I-04). */
class AuthorizationCodeFlowIT extends IntegrationTest {

  @Test
  void issuesTokensScopedToTheSelectedTenant() throws Exception {
    var tokens = userTokens("alice@acme.test", "acme");

    var access = verify(tokens.get("access_token").asText());
    assertThat(access.getIssuer()).isEqualTo(ISSUER);
    assertThat(access.getAudience()).containsExactly("tenanthub-api");
    assertThat(access.getSubject()).isEqualTo(userId("alice@acme.test").toString());
    assertThat(access.getStringClaim("tid")).isEqualTo(ACME.toString());
    assertThat(access.getStringClaim("plan")).isEqualTo("PRO");
    assertThat(access.getStringListClaim("roles")).containsExactly("OWNER");
    assertThat(access.getExpirationTime().getTime() - access.getIssueTime().getTime())
        .isEqualTo(300_000);
    assertThat(SignedJWT.parse(tokens.get("access_token").asText()).getHeader().getKeyID())
        .isNotBlank();

    var id = verify(tokens.get("id_token").asText());
    assertThat(id.getSubject()).isEqualTo(userId("alice@acme.test").toString());
    assertThat(id.getAudience()).containsExactly(SPA);
    assertThat(tokens.get("refresh_token").asText()).isNotBlank();
  }

  @Test
  void userInTwoTenantsGetsTheRoleOfTheSelectedOne() throws Exception {
    var access = verify(userTokens("bob@acme.test", "globex").get("access_token").asText());
    assertThat(access.getStringClaim("tid")).isEqualTo(GLOBEX.toString());
    assertThat(access.getStringClaim("plan")).isEqualTo("FREE");
    assertThat(access.getStringListClaim("roles")).containsExactly("VIEWER");
  }

  @Test
  void userInTwoTenantsMustChooseOne() throws Exception {
    var pkce = Pkce.random();
    var response = exchangeCode(authorize(login("bob@acme.test"), null, pkce), pkce.verifier());
    assertThat(response.getStatus()).isEqualTo(400);
    assertThat(error(response)).isEqualTo("invalid_grant");
  }

  @Test
  void nonMemberAndUnknownTenantGetTheSameRejection() throws Exception {
    for (String tenant : List.of("globex", "does-not-exist")) {
      var pkce = Pkce.random();
      var response =
          exchangeCode(authorize(login("alice@acme.test"), tenant, pkce), pkce.verifier());
      assertThat(response.getStatus()).isEqualTo(400);
      assertThat(body(response).toString())
          .isEqualTo(
              "{\"error_description\":\"no membership for the requested tenant\",\"error\":\"invalid_grant\"}");
    }
  }

  @Test
  void authorizeWithoutPkceIsRejected() throws Exception {
    String location =
        mvc.perform(authorizeRequest(login("alice@acme.test"), "acme"))
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    assertThat(query(location, "error")).isEqualTo("invalid_request");
    assertThat(query(location, "code")).isNull();
  }

  @Test
  void plainChallengeMethodIsRejected() throws Exception {
    var pkce = Pkce.random();
    String location =
        mvc.perform(
                authorizeRequest(login("alice@acme.test"), "acme")
                    .queryParam("code_challenge", pkce.verifier())
                    .queryParam("code_challenge_method", "plain"))
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    assertThat(query(location, "error")).isEqualTo("invalid_request");
    assertThat(query(location, "code")).isNull();
  }

  @Test
  void wrongCodeVerifierIsRejected() throws Exception {
    String code = authorize(login("alice@acme.test"), "acme", Pkce.random());
    var response = exchangeCode(code, Pkce.random().verifier());
    assertThat(response.getStatus()).isEqualTo(400);
    assertThat(error(response)).isEqualTo("invalid_grant");
  }

  @Test
  void replayedCodeFailsAndRevokesTokensIssuedWithIt() throws Exception {
    var pkce = Pkce.random();
    String code = authorize(login("alice@acme.test"), "acme", pkce);
    var first = body(exchangeCode(code, pkce.verifier()));

    var replay = exchangeCode(code, pkce.verifier());
    assertThat(replay.getStatus()).isEqualTo(400);
    assertThat(error(replay)).isEqualTo("invalid_grant");

    var refresh = refresh(first.get("refresh_token").asText());
    assertThat(refresh.getStatus()).isEqualTo(400);
    assertThat(error(refresh)).isEqualTo("invalid_grant");
  }

  @Test
  void unregisteredRedirectUriNeverRedirects() throws Exception {
    var response =
        mvc.perform(
                get("/oauth2/authorize")
                    .session(login("alice@acme.test"))
                    .queryParam("response_type", "code")
                    .queryParam("client_id", SPA)
                    .queryParam("redirect_uri", "https://evil.test/callback")
                    .queryParam("scope", "openid")
                    .queryParam("code_challenge", Pkce.random().challenge())
                    .queryParam("code_challenge_method", "S256"))
            .andReturn()
            .getResponse();
    assertThat(response.getStatus()).isEqualTo(400);
    assertThat(response.getRedirectedUrl()).isNull();
  }

  @Test
  void unauthenticatedBrowserIsSentToLogin() throws Exception {
    var response =
        mvc.perform(
                authorizeRequest(new MockHttpSession(), "acme")
                    .accept(MediaType.TEXT_HTML)
                    .queryParam("code_challenge", Pkce.random().challenge())
                    .queryParam("code_challenge_method", "S256"))
            .andReturn()
            .getResponse();
    assertThat(response.getRedirectedUrl()).endsWith("/login");
  }

  @Test
  void discoveryAdvertisesFixedIssuerAndOnlyS256() throws Exception {
    var config =
        body(
            mvc.perform(get("/.well-known/openid-configuration").header("Host", "attacker.test"))
                .andReturn()
                .getResponse());
    assertThat(config.get("issuer").asText()).isEqualTo(ISSUER);
    assertThat(config.get("jwks_uri").asText()).isEqualTo(ISSUER + "/oauth2/jwks");
    assertThat(config.get("code_challenge_methods_supported").toString()).isEqualTo("[\"S256\"]");
  }

  @Test
  void tokenEndpointAcceptsCrossOriginCallsOnlyFromRegisteredSpaOrigins() throws Exception {
    var allowed =
        mvc.perform(
                org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options(
                        "/oauth2/token")
                    .header("Origin", "http://127.0.0.1:5173")
                    .header("Access-Control-Request-Method", "POST"))
            .andReturn()
            .getResponse();
    assertThat(allowed.getHeader("Access-Control-Allow-Origin")).isEqualTo("http://127.0.0.1:5173");
    assertThat(allowed.getHeader("Access-Control-Allow-Credentials")).isNull();
    var denied =
        mvc.perform(
                org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options(
                        "/oauth2/token")
                    .header("Origin", "https://evil.test")
                    .header("Access-Control-Request-Method", "POST"))
            .andReturn()
            .getResponse();
    assertThat(denied.getStatus()).isEqualTo(403);
    assertThat(denied.getHeader("Access-Control-Allow-Origin")).isNull();
  }
}
