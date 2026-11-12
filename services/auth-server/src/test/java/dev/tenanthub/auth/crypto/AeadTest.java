package dev.tenanthub.auth.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class AeadTest {

  private final Aead aead = new Aead(new byte[32]);
  private final byte[] plain = "secret".getBytes(StandardCharsets.UTF_8);
  private final byte[] aad = "kid-1".getBytes(StandardCharsets.UTF_8);

  @Test
  void roundTripsWithFreshIvEachTime() {
    byte[] a = aead.encrypt(plain, aad);
    assertThat(aead.decrypt(a, aad)).isEqualTo(plain);
    assertThat(aead.encrypt(plain, aad)).isNotEqualTo(a);
  }

  @Test
  void rejectsWrongAadOrTamperedCiphertext() {
    byte[] blob = aead.encrypt(plain, aad);
    assertThatThrownBy(() -> aead.decrypt(blob, "kid-2".getBytes(StandardCharsets.UTF_8)))
        .isInstanceOf(IllegalStateException.class);
    blob[blob.length - 1] ^= 1;
    assertThatThrownBy(() -> aead.decrypt(blob, aad)).isInstanceOf(IllegalStateException.class);
  }

  @Test
  void rejectsKeysThatAreNot256Bits() {
    assertThatThrownBy(() -> new Aead(new byte[16])).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> Aead.fromBase64("")).isInstanceOf(IllegalStateException.class);
  }
}
