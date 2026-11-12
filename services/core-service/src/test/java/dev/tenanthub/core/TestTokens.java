package dev.tenanthub.core;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;

/**
 * Emissor de tokens de teste: uma chave confiável publicada num JWKS local, como o auth-server
 * faria.
 */
public final class TestTokens {

  public static final String ISSUER = "http://auth.tenanthub.test";
  public static final UUID ACME = UUID.fromString("00000000-0000-0000-0000-00000000ac01");
  public static final UUID GLOBEX = UUID.fromString("00000000-0000-0000-0000-00000000610b");

  public static final RSAKey TRUSTED = rsa("trusted-1");
  public static final String JWKS_URI = serveJwks();

  private TestTokens() {}

  public static RSAKey rsa(String kid) {
    try {
      return new RSAKeyGenerator(2048).keyID(kid).keyUse(KeyUse.SIGNATURE).generate();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  public static JWTClaimsSet.Builder claims(UUID tenant) {
    Instant now = Instant.now();
    return new JWTClaimsSet.Builder()
        .issuer(ISSUER)
        .audience("tenanthub-api")
        .subject(UUID.randomUUID().toString())
        .claim("tid", tenant.toString())
        .issueTime(Date.from(now))
        .notBeforeTime(Date.from(now))
        .expirationTime(Date.from(now.plusSeconds(300)));
  }

  public static String user(UUID tenant, String role) {
    return sign(TRUSTED, claims(tenant).claim("roles", List.of(role)).build());
  }

  public static String user(UUID tenant, String role, String subject) {
    return sign(TRUSTED, claims(tenant).subject(subject).claim("roles", List.of(role)).build());
  }

  public static String client(UUID tenant, String... scopes) {
    return sign(
        TRUSTED,
        claims(tenant).subject("acme-integration").claim("scope", List.of(scopes)).build());
  }

  public static String with(UUID tenant, Consumer<JWTClaimsSet.Builder> customizer) {
    var b = claims(tenant).claim("roles", List.of("OWNER"));
    customizer.accept(b);
    return sign(TRUSTED, b.build());
  }

  public static String sign(RSAKey key, JWTClaimsSet claims) {
    return sign(
        key,
        new JWSHeader.Builder(JWSAlgorithm.RS256)
            .keyID(key.getKeyID())
            .type(JOSEObjectType.JWT)
            .build(),
        claims);
  }

  public static String sign(RSAKey key, JWSHeader header, JWTClaimsSet claims) {
    try {
      var jwt = new SignedJWT(header, claims);
      jwt.sign(new RSASSASigner(key));
      return jwt.serialize();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static String serveJwks() {
    try {
      byte[] body = new JWKSet(TRUSTED.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
      HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
      server.createContext(
          "/jwks",
          ex -> {
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
          });
      server.start();
      return "http://127.0.0.1:" + server.getAddress().getPort() + "/jwks";
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }
}
