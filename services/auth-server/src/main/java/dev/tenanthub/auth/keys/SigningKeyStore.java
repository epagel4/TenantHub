package dev.tenanthub.auth.keys;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import dev.tenanthub.auth.config.AuthProperties;
import dev.tenanthub.auth.crypto.Aead;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.text.ParseException;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Chaves de assinatura persistidas e cifradas, compartilhadas entre instâncias do auth-server.
 *
 * <p>Rotação: a chave ACTIVE vira RETIRED (continua no JWKS para validar tokens antigos) e uma nova
 * ACTIVE passa a assinar. RETIRED mais velhas que {@code retention} saem do JWKS.
 */
@Component
public class SigningKeyStore {

  private final JdbcClient jdbc;
  private final TransactionTemplate tx;
  private final Aead aead;
  private final Clock clock;
  private final AuthProperties.Keys config;

  public SigningKeyStore(
      JdbcClient jdbc, TransactionTemplate tx, AuthProperties props, Clock clock) {
    this.jdbc = jdbc;
    this.tx = tx;
    this.aead = Aead.fromBase64(props.kek());
    this.clock = clock;
    this.config = props.keys();
  }

  // shortcut: lê e decifra a cada emissão de token; um cache curto entra se o volume de tokens
  // pedir.
  public RSAKey activeKey() {
    return jdbc.sql("SELECT kid, jwk_enc FROM signing_keys WHERE status = 'ACTIVE'")
        .query((rs, i) -> decrypt(rs.getString(1), rs.getBytes(2)))
        .optional()
        .orElseThrow(() -> new IllegalStateException("no active signing key"));
  }

  /** ACTIVE + RETIRED ainda no período de retenção. */
  public List<JWK> publishedKeys() {
    return jdbc.sql("SELECT kid, jwk_enc FROM signing_keys ORDER BY created_at DESC")
        .query((rs, i) -> (JWK) decrypt(rs.getString(1), rs.getBytes(2)))
        .list();
  }

  /** Cria a primeira chave, rotaciona se a ativa venceu e remove aposentadas fora da retenção. */
  public void rotateIfDue() {
    tx.executeWithoutResult(
        s -> {
          lock();
          Instant now = clock.instant();
          Instant activeSince =
              jdbc.sql("SELECT created_at FROM signing_keys WHERE status = 'ACTIVE'")
                  .query(Timestamp.class)
                  .optional()
                  .map(Timestamp::toInstant)
                  .orElse(null);
          if (activeSince == null || !activeSince.plus(config.rotationInterval()).isAfter(now)) {
            retireActiveAndCreate(now);
          }
          purgeRetiredBefore(now.minus(config.retention()));
        });
  }

  /** Rotação imediata (ex.: suspeita de comprometimento). */
  public void rotate() {
    tx.executeWithoutResult(
        s -> {
          lock();
          retireActiveAndCreate(clock.instant());
        });
  }

  /**
   * Remove do JWKS chaves aposentadas antes de {@code cutoff}; tokens assinados por elas param de
   * validar.
   */
  public void purgeRetiredBefore(Instant cutoff) {
    jdbc.sql("DELETE FROM signing_keys WHERE status = 'RETIRED' AND retired_at < ?")
        .param(Timestamp.from(cutoff))
        .update();
  }

  // Serializa rotações entre instâncias; liberado no fim da transação.
  private void lock() {
    jdbc.sql("SELECT pg_advisory_xact_lock(hashtext('signing_keys'))").query().singleRow();
  }

  private void retireActiveAndCreate(Instant now) {
    jdbc.sql("UPDATE signing_keys SET status = 'RETIRED', retired_at = ? WHERE status = 'ACTIVE'")
        .param(Timestamp.from(now))
        .update();
    RSAKey key = generate(now);
    jdbc.sql(
            "INSERT INTO signing_keys (kid, jwk_enc, status, created_at) VALUES (?, ?, 'ACTIVE', ?)")
        .param(key.getKeyID())
        .param(
            aead.encrypt(key.toJSONString().getBytes(StandardCharsets.UTF_8), aad(key.getKeyID())))
        .param(Timestamp.from(now))
        .update();
  }

  private static RSAKey generate(Instant now) {
    try {
      return new RSAKeyGenerator(2048)
          .keyID(UUID.randomUUID().toString())
          .keyUse(KeyUse.SIGNATURE)
          .algorithm(JWSAlgorithm.RS256)
          .issueTime(Date.from(now))
          .generate();
    } catch (JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

  private RSAKey decrypt(String kid, byte[] blob) {
    try {
      return RSAKey.parse(new String(aead.decrypt(blob, aad(kid)), StandardCharsets.UTF_8));
    } catch (ParseException e) {
      throw new IllegalStateException("corrupt signing key " + kid, e);
    }
  }

  private static byte[] aad(String kid) {
    return kid.getBytes(StandardCharsets.UTF_8);
  }
}
