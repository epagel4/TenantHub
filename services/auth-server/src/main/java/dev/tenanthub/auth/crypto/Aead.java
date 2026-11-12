package dev.tenanthub.auth.crypto;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** AES-256-GCM com IV aleatório de 96 bits prefixado ao cifrado: {@code iv ‖ ciphertext ‖ tag}. */
public final class Aead {

  private static final int IV_BYTES = 12;
  private static final int TAG_BITS = 128;

  private final SecretKeySpec key;
  private final SecureRandom random = new SecureRandom();

  public Aead(byte[] key) {
    if (key.length != 32) {
      throw new IllegalArgumentException("KEK must be 256 bits (32 bytes)");
    }
    this.key = new SecretKeySpec(key, "AES");
  }

  public static Aead fromBase64(String base64Key) {
    if (base64Key == null || base64Key.isBlank()) {
      throw new IllegalStateException("TENANTHUB_KEK is not set");
    }
    return new Aead(Base64.getDecoder().decode(base64Key));
  }

  public byte[] encrypt(byte[] plaintext, byte[] aad) {
    byte[] iv = new byte[IV_BYTES];
    random.nextBytes(iv);
    try {
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
      cipher.updateAAD(aad);
      byte[] ct = cipher.doFinal(plaintext);
      return ByteBuffer.allocate(iv.length + ct.length).put(iv).put(ct).array();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("encryption failed", e);
    }
  }

  /** Falha se o cifrado, o IV ou o AAD tiverem sido alterados. */
  public byte[] decrypt(byte[] blob, byte[] aad) {
    try {
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, blob, 0, IV_BYTES));
      cipher.updateAAD(aad);
      return cipher.doFinal(blob, IV_BYTES, blob.length - IV_BYTES);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("decryption failed", e);
    }
  }
}
