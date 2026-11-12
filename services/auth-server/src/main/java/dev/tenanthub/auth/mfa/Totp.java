package dev.tenanthub.auth.mfa;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.OptionalLong;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** TOTP (RFC 6238) sobre HOTP (RFC 4226): HMAC-SHA1, passo de 30 s. */
public final class Totp {

  public static final int STEP_SECONDS = 30;

  /** Tolerância de relógio: aceita o passo atual e um de cada lado. */
  public static final int WINDOW = 1;

  private Totp() {}

  public static long step(Instant t) {
    return Math.floorDiv(t.getEpochSecond(), STEP_SECONDS);
  }

  public static String code(byte[] secret, long step, int digits) {
    try {
      Mac mac = Mac.getInstance("HmacSHA1");
      mac.init(new SecretKeySpec(secret, "HmacSHA1"));
      byte[] h = mac.doFinal(ByteBuffer.allocate(8).putLong(step).array());
      int offset = h[h.length - 1] & 0x0f;
      int binary =
          ((h[offset] & 0x7f) << 24)
              | ((h[offset + 1] & 0xff) << 16)
              | ((h[offset + 2] & 0xff) << 8)
              | (h[offset + 3] & 0xff);
      int mod = (int) Math.pow(10, digits);
      String code = Integer.toString(binary % mod);
      return "0".repeat(digits - code.length()) + code;
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Passo em que {@code code} confere (dentro da janela), comparando em tempo constante. */
  public static OptionalLong matchingStep(byte[] secret, String code, Instant now) {
    if (code == null || !code.matches("\\d{6}")) {
      return OptionalLong.empty();
    }
    long current = step(now);
    for (long s = current - WINDOW; s <= current + WINDOW; s++) {
      if (MessageDigest.isEqual(code(secret, s, 6).getBytes(), code.getBytes())) {
        return OptionalLong.of(s);
      }
    }
    return OptionalLong.empty();
  }
}
