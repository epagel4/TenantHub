package dev.tenanthub.auth.mfa;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class TotpTest {

  /** Segredo dos vetores SHA-1 do RFC 6238, Apêndice B. */
  private static final byte[] RFC_SECRET =
      "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

  @ParameterizedTest(name = "T={0} → {1}")
  @CsvSource({
    "59, 94287082",
    "1111111109, 07081804",
    "1111111111, 14050471",
    "1234567890, 89005924",
    "2000000000, 69279037",
    "20000000000, 65353130"
  })
  void matchesRfc6238TestVectors(long epochSeconds, String expected) {
    assertThat(Totp.code(RFC_SECRET, Totp.step(Instant.ofEpochSecond(epochSeconds)), 8))
        .isEqualTo(expected);
  }

  @Test
  void acceptsOneStepOfClockDriftEachWayAndNothingMore() {
    Instant now = Instant.ofEpochSecond(1_700_000_000L);
    long step = Totp.step(now);
    for (long s = step - 1; s <= step + 1; s++) {
      assertThat(Totp.matchingStep(RFC_SECRET, Totp.code(RFC_SECRET, s, 6), now)).hasValue(s);
    }
    assertThat(Totp.matchingStep(RFC_SECRET, Totp.code(RFC_SECRET, step - 2, 6), now)).isEmpty();
    assertThat(Totp.matchingStep(RFC_SECRET, Totp.code(RFC_SECRET, step + 2, 6), now)).isEmpty();
  }

  @Test
  void rejectsMalformedCodes() {
    Instant now = Instant.now();
    assertThat(Totp.matchingStep(RFC_SECRET, null, now)).isEmpty();
    assertThat(Totp.matchingStep(RFC_SECRET, "12345", now)).isEmpty();
    assertThat(Totp.matchingStep(RFC_SECRET, "abcdef", now)).isEmpty();
  }

  @Test
  void base32MatchesRfc4648WithoutPadding() {
    assertThat(Base32.encode("f".getBytes())).isEqualTo("MY");
    assertThat(Base32.encode("foobar".getBytes())).isEqualTo("MZXW6YTBOI");
    assertThat(Base32.encode(RFC_SECRET)).isEqualTo("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
  }
}
