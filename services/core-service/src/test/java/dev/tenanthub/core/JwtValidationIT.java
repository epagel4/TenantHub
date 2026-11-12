package dev.tenanthub.core;

import static dev.tenanthub.core.TestTokens.ACME;
import static dev.tenanthub.core.TestTokens.TRUSTED;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.time.Instant;
import java.util.Date;
import java.util.stream.Stream;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/** Ameaças S-03 / T-04: todo token forjado, adulterado ou fora do contrato → 401. */
class JwtValidationIT extends IntegrationTest {

  static Stream<Named<String>> rejectedTokens() throws Exception {
    var claims = TestTokens.claims(ACME).claim("roles", java.util.List.of("OWNER")).build();
    RSAKey rogue = TestTokens.rsa("rogue");
    RSAKey sameKidOtherKey = TestTokens.rsa(TRUSTED.getKeyID());

    // HS256 usando a chave pública RSA como segredo HMAC (confusão de algoritmo)
    var hs =
        new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.HS256).keyID(TRUSTED.getKeyID()).build(), claims);
    hs.sign(new MACSigner(TRUSTED.toPublicJWK().toRSAPublicKey().getEncoded()));

    // jku/jwk embutidos apontando para a chave do atacante
    var jku =
        new JWSHeader.Builder(JWSAlgorithm.RS256)
            .keyID("rogue")
            .jwkURL(URI.create("http://attacker.test/jwks"))
            .build();
    var embedded =
        new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("rogue").jwk(rogue.toPublicJWK()).build();

    String valid = TestTokens.user(ACME, "OWNER");
    String[] parts = valid.split("\\.");
    String tamperedPayload =
        java.util.Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(
                TestTokens.claims(TestTokens.GLOBEX)
                    .claim("roles", java.util.List.of("OWNER"))
                    .build()
                    .toString()
                    .getBytes());

    Instant now = Instant.now();
    return Stream.of(
        Named.of("alg=none", new PlainJWT(claims).serialize()),
        Named.of("HS256 com a chave pública como segredo", hs.serialize()),
        Named.of("assinado por chave desconhecida", TestTokens.sign(rogue, claims)),
        Named.of("kid confiável, chave diferente", TestTokens.sign(sameKidOtherKey, claims)),
        Named.of("header jku do atacante", TestTokens.sign(rogue, jku, claims)),
        Named.of("header jwk embutido", TestTokens.sign(rogue, embedded, claims)),
        Named.of("payload trocado (outro tid)", parts[0] + "." + tamperedPayload + "." + parts[2]),
        Named.of(
            "expirado",
            TestTokens.with(ACME, b -> b.expirationTime(Date.from(now.minusSeconds(300))))),
        Named.of(
            "nbf no futuro",
            TestTokens.with(ACME, b -> b.notBeforeTime(Date.from(now.plusSeconds(300))))),
        Named.of("issuer errado", TestTokens.with(ACME, b -> b.issuer("http://evil.test"))),
        Named.of("audience errada", TestTokens.with(ACME, b -> b.audience("other-api"))),
        Named.of("sem audience", TestTokens.with(ACME, b -> b.audience((String) null))),
        Named.of("sem tid", TestTokens.with(ACME, b -> b.claim("tid", null))),
        Named.of("tid não-UUID", TestTokens.with(ACME, b -> b.claim("tid", "acme"))),
        Named.of("lixo", "abc.def.ghi"));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("rejectedTokens")
  void rejects(String token) throws Exception {
    mvc.perform(get("/api/me").header("Authorization", bearer(token)))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void rejectsMissingTokenAndTokenInQueryString() throws Exception {
    mvc.perform(get("/api/me")).andExpect(status().isUnauthorized());
    mvc.perform(get("/api/me").queryParam("access_token", TestTokens.user(ACME, "OWNER")))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void acceptsAValidTokenAndExposesTenantAndPermissions() throws Exception {
    mvc.perform(
            get("/api/me")
                .header("Authorization", bearer(TestTokens.user(ACME, "VIEWER", "user-1"))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.tenantId").value(ACME.toString()))
        .andExpect(jsonPath("$.subject").value("user-1"))
        .andExpect(jsonPath("$.kind").value("USER"))
        .andExpect(jsonPath("$.permissions.length()").value(6));
  }

  @Test
  void jwksUnderTestPublishesOnlyTheTrustedKey() throws Exception {
    assertThat(JWKSet.load(URI.create(TestTokens.JWKS_URI).toURL()).getKeys())
        .singleElement()
        .satisfies(k -> assertThat(k.getKeyID()).isEqualTo(TRUSTED.getKeyID()));
  }
}
