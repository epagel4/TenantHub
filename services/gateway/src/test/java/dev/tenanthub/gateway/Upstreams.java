package dev.tenanthub.gateway;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Stand-ins dos serviços atrás do gateway: "core" e "auth" devolvem em eco o que receberam; o auth
 * também serve JWKS e um /oauth2/token que conhece uma única API key válida.
 */
final class Upstreams {

  static final String ISSUER = "http://auth.tenanthub.test";
  static final String GATEWAY_SECRET = "gw-secret";
  static final String VALID_API_KEY = "th_live_aaaaaaaaaaaa_" + "b".repeat(52);
  static final UUID API_KEY_TENANT = UUID.randomUUID();

  static final RSAKey KEY = rsa();
  static final AtomicInteger coreCalls = new AtomicInteger();
  static final AtomicInteger tokenCalls = new AtomicInteger();
  static final String CORE = start("core");
  static final String AUTH = start("auth");

  private static final ObjectMapper JSON = new ObjectMapper();

  private Upstreams() {}

  static String user(UUID tenant, String plan) {
    return token(tenant, plan, UUID.randomUUID().toString());
  }

  static String token(UUID tenant, String plan, String subject) {
    Instant now = Instant.now();
    var claims =
        new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .audience("tenanthub-api")
            .subject(subject)
            .claim("tid", tenant.toString())
            .claim("plan", plan)
            .claim("roles", List.of("OWNER"))
            .issueTime(Date.from(now))
            .notBeforeTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(300)))
            .build();
    try {
      var jwt =
          new SignedJWT(
              new JWSHeader.Builder(JWSAlgorithm.RS256)
                  .keyID(KEY.getKeyID())
                  .type(JOSEObjectType.JWT)
                  .build(),
              claims);
      jwt.sign(new RSASSASigner(KEY));
      return jwt.serialize();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static String start(String service) {
    try {
      HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
      server.createContext("/", ex -> echo(service, ex));
      if (service.equals("auth")) {
        server.createContext(
            "/jwks", ex -> reply(ex, 200, new JWKSet(KEY.toPublicJWK()).toString()));
        server.createContext("/oauth2/token", Upstreams::token);
      }
      server.start();
      return "http://127.0.0.1:" + server.getAddress().getPort();
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }

  private static void echo(String service, HttpExchange ex) throws IOException {
    if (service.equals("core")) {
      coreCalls.incrementAndGet();
    }
    Map<String, String> headers = new TreeMap<>();
    ex.getRequestHeaders().forEach((k, v) -> headers.put(k.toLowerCase(), String.join(",", v)));
    reply(
        ex,
        200,
        JSON.writeValueAsString(
            Map.of("service", service, "path", ex.getRequestURI().getPath(), "headers", headers)));
  }

  private static void token(HttpExchange ex) throws IOException {
    tokenCalls.incrementAndGet();
    String expectedAuth =
        "Basic "
            + Base64.getEncoder()
                .encodeToString(
                    ("tenanthub-gateway:" + GATEWAY_SECRET).getBytes(StandardCharsets.UTF_8));
    String form = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
    boolean validKey =
        form.contains("api_key=" + VALID_API_KEY)
            && form.contains(URLDecoder.decode("grant_type=urn", StandardCharsets.UTF_8));
    if (!expectedAuth.equals(ex.getRequestHeaders().getFirst("Authorization"))) {
      reply(ex, 401, "{\"error\":\"invalid_client\"}");
    } else if (!validKey) {
      reply(ex, 400, "{\"error\":\"invalid_grant\"}");
    } else {
      String jwt = token(API_KEY_TENANT, "PRO", "apikey:aaaaaaaaaaaa");
      reply(
          ex,
          200,
          "{\"access_token\":\"" + jwt + "\",\"token_type\":\"Bearer\",\"expires_in\":300}");
    }
  }

  private static void reply(HttpExchange ex, int status, String body) throws IOException {
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    ex.getResponseHeaders().add("Content-Type", "application/json");
    ex.sendResponseHeaders(status, bytes.length);
    ex.getResponseBody().write(bytes);
    ex.close();
  }

  private static RSAKey rsa() {
    try {
      return new RSAKeyGenerator(2048).keyID("gw-test").generate();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  /** Propriedades comuns a todas as instâncias de gateway dos testes. */
  static Map<String, Object> properties(String redisUri) {
    return Map.ofEntries(
        Map.entry("tenanthub.issuer", ISSUER),
        Map.entry("tenanthub.jwk-set-uri", AUTH + "/jwks"),
        Map.entry("tenanthub.token-uri", AUTH + "/oauth2/token"),
        Map.entry("tenanthub.core-uri", CORE),
        Map.entry("tenanthub.auth-uri", AUTH),
        Map.entry("tenanthub.gateway-client-secret", GATEWAY_SECRET),
        Map.entry("tenanthub.redis-uri", redisUri),
        Map.entry("tenanthub.cors-origins", "https://app.tenanthub.test"),
        Map.entry("tenanthub.plans.FREE", "5"),
        Map.entry("tenanthub.plans.PRO", "20"),
        Map.entry("tenanthub.plans.ENTERPRISE", "200"),
        Map.entry("tenanthub.per-ip-per-minute", "100000"));
  }
}
