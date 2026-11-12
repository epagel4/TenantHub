package dev.tenanthub.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.web.util.UriComponentsBuilder;
import org.testcontainers.containers.PostgreSQLContainer;

/** Contexto único (cacheado entre as classes) com Postgres real e o seed de demonstração. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(IntegrationTest.Containers.class)
public abstract class IntegrationTest {

  protected static final String SPA = "tenanthub-spa";
  protected static final String REDIRECT = "http://127.0.0.1:5173/callback";
  protected static final String PASSWORD = "correct-horse-battery";
  protected static final String M2M = "acme-integration";
  protected static final String M2M_SECRET = "m2m-test-secret";
  protected static final String ISSUER = "http://auth.tenanthub.test";
  protected static final UUID ACME = UUID.fromString("00000000-0000-0000-0000-00000000ac01");
  protected static final UUID GLOBEX = UUID.fromString("00000000-0000-0000-0000-00000000610b");

  @TestConfiguration(proxyBeanMethods = false)
  static class Containers {
    @Bean
    @ServiceConnection
    PostgreSQLContainer<?> postgres() {
      return new PostgreSQLContainer<>("postgres:17-alpine");
    }
  }

  @Autowired protected MockMvc mvc;
  @Autowired protected ObjectMapper json;
  @Autowired protected JdbcClient jdbc;

  protected record Pkce(String verifier, String challenge) {
    public static Pkce random() throws Exception {
      byte[] bytes = new byte[32];
      new SecureRandom().nextBytes(bytes);
      String verifier = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
      byte[] digest =
          MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
      return new Pkce(verifier, Base64.getUrlEncoder().withoutPadding().encodeToString(digest));
    }
  }

  protected MockHttpSession login(String email) throws Exception {
    var session = new MockHttpSession();
    var response =
        mvc.perform(
                post("/login")
                    .session(session)
                    .with(csrf())
                    .with(fromRandomIp())
                    .param("username", email)
                    .param("password", PASSWORD))
            .andReturn()
            .getResponse();
    assertThat(response.getRedirectedUrl()).doesNotContain("error");
    return session;
  }

  /**
   * Cada login de teste vem de um IP diferente: o rate limit por IP (10/min) não vaza entre testes.
   */
  protected static RequestPostProcessor fromRandomIp() {
    String ip =
        "10." + RANDOM.nextInt(256) + "." + RANDOM.nextInt(256) + "." + (1 + RANDOM.nextInt(254));
    return r -> {
      r.setRemoteAddr(ip);
      return r;
    };
  }

  private static final SecureRandom RANDOM = new SecureRandom();

  protected MockHttpServletRequestBuilder authorizeRequest(MockHttpSession session, String tenant) {
    var req =
        get("/oauth2/authorize")
            .session(session)
            .queryParam("response_type", "code")
            .queryParam("client_id", SPA)
            .queryParam("redirect_uri", REDIRECT)
            .queryParam("scope", "openid profile")
            .queryParam("state", "st-123");
    return tenant == null ? req : req.queryParam("tenant", tenant);
  }

  /** /oauth2/authorize com PKCE S256; devolve o code do redirect. */
  protected String authorize(MockHttpSession session, String tenant, Pkce pkce) throws Exception {
    String location =
        mvc.perform(
                authorizeRequest(session, tenant)
                    .queryParam("code_challenge", pkce.challenge())
                    .queryParam("code_challenge_method", "S256"))
            .andReturn()
            .getResponse()
            .getRedirectedUrl();
    assertThat(location).startsWith(REDIRECT).contains("state=st-123");
    return query(location, "code");
  }

  protected MockHttpServletResponse exchangeCode(String code, String verifier) throws Exception {
    return mvc.perform(
            post("/oauth2/token")
                .param("grant_type", "authorization_code")
                .param("code", code)
                .param("redirect_uri", REDIRECT)
                .param("client_id", SPA)
                .param("code_verifier", verifier))
        .andReturn()
        .getResponse();
  }

  protected MockHttpServletResponse refresh(String refreshToken) throws Exception {
    return mvc.perform(
            post("/oauth2/token")
                .param("grant_type", "refresh_token")
                .param("client_id", SPA)
                .param("refresh_token", refreshToken))
        .andReturn()
        .getResponse();
  }

  /** Login + authorize + troca do code: o fluxo completo da SPA. */
  protected JsonNode userTokens(String email, String tenant) throws Exception {
    var pkce = Pkce.random();
    var response = exchangeCode(authorize(login(email), tenant, pkce), pkce.verifier());
    assertThat(response.getStatus()).as(response.getContentAsString()).isEqualTo(200);
    return body(response);
  }

  protected JsonNode body(MockHttpServletResponse response) throws Exception {
    return json.readTree(response.getContentAsString());
  }

  protected String error(MockHttpServletResponse response) throws Exception {
    return body(response).path("error").asText();
  }

  /** Verifica assinatura RS256 contra o JWKS publicado e devolve as claims. */
  protected JWTClaimsSet verify(String jwt) throws Exception {
    SignedJWT signed = SignedJWT.parse(jwt);
    assertThat(signed.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
    JWK key = jwks().getKeyByKeyId(signed.getHeader().getKeyID());
    assertThat(key).as("kid %s no JWKS", signed.getHeader().getKeyID()).isNotNull();
    assertThat(signed.verify(new RSASSAVerifier(key.toRSAKey()))).isTrue();
    return signed.getJWTClaimsSet();
  }

  protected JWKSet jwks() throws Exception {
    return JWKSet.parse(
        mvc.perform(get("/oauth2/jwks")).andReturn().getResponse().getContentAsString());
  }

  protected UUID userId(String email) {
    return jdbc.sql("SELECT id FROM users WHERE email = ?").param(email).query(UUID.class).single();
  }

  protected static String query(String uri, String name) {
    return UriComponentsBuilder.fromUriString(uri).build().getQueryParams().getFirst(name);
  }
}
