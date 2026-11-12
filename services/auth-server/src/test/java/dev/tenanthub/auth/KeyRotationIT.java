package dev.tenanthub.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jwt.SignedJWT;
import dev.tenanthub.auth.keys.SigningKeyStore;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

/** Rotação de chaves via JWKS e proteção da chave privada (S-03, S-09). */
class KeyRotationIT extends IntegrationTest {

  @Autowired SigningKeyStore keys;

  private String m2mToken() throws Exception {
    return body(mvc.perform(
                post("/oauth2/token")
                    .with(httpBasic(M2M, M2M_SECRET))
                    .param("grant_type", "client_credentials")
                    .param("scope", "projects:read"))
            .andReturn()
            .getResponse())
        .get("access_token")
        .asText();
  }

  private static String kid(String jwt) throws Exception {
    return SignedJWT.parse(jwt).getHeader().getKeyID();
  }

  @Test
  void jwksPublishesOnlyPublicSigningKeys() throws Exception {
    String raw = mvc.perform(get("/oauth2/jwks")).andReturn().getResponse().getContentAsString();
    assertThat(raw).doesNotContain("\"d\"", "\"p\"", "\"q\"", "\"dp\"", "\"dq\"", "\"qi\"");
    assertThat(jwks().getKeys())
        .isNotEmpty()
        .allSatisfy(
            k -> {
              assertThat(k.isPrivate()).isFalse();
              assertThat(k.getKeyUse()).isEqualTo(KeyUse.SIGNATURE);
              assertThat(k.getAlgorithm().getName()).isEqualTo("RS256");
              assertThat(k.getKeyID()).isNotBlank();
            });
  }

  @Test
  void privateKeysAreEncryptedAtRest() {
    var blobs = jdbc.sql("SELECT jwk_enc FROM signing_keys").query(byte[].class).list();
    assertThat(blobs)
        .isNotEmpty()
        .allSatisfy(
            b ->
                assertThat(new String(b, StandardCharsets.ISO_8859_1))
                    .doesNotContain("\"kty\"", "RSA"));
  }

  @Test
  void rotationKeepsOldTokensValidUntilTheRetiredKeyIsPurged() throws Exception {
    String before = m2mToken();

    keys.rotate();
    String after = m2mToken();

    assertThat(kid(after)).isNotEqualTo(kid(before));
    assertThat(keys.activeKey().getKeyID()).isEqualTo(kid(after));
    verify(before); // chave aposentada continua no JWKS
    verify(after);

    keys.purgeRetiredBefore(Instant.now().plusSeconds(1));

    assertThat(jwks().getKeyByKeyId(kid(before))).isNull();
    verify(after);
  }

  @Test
  void scheduledCheckDoesNotRotateAFreshKey() {
    String active = keys.activeKey().getKeyID();
    keys.rotateIfDue();
    assertThat(keys.activeKey().getKeyID()).isEqualTo(active);
  }
}
