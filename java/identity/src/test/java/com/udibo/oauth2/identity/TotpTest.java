package com.udibo.oauth2.identity;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class TotpTest {
  private static final Secret BASE32 = Secret.of("JBSWY3DPEHPK3PXP");

  private static byte[] key(Map<String, Object> c) {
    Object hex = c.get("secret_hex");
    return hex != null
        ? HexFormat.of().parseHex((String) hex)
        : Totp.decodeSecret((String) c.get("secret_base32"));
  }

  /** conformance/vectors/totp.json. */
  @TestFactory
  Stream<DynamicTest> totpVectors() {
    return Fixtures.cases("totp.json", "cases").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                (String) c.get("name"),
                () -> {
                  TotpParams params =
                      new TotpParams(
                          ((Number) c.get("digits")).intValue(),
                          ((Number) c.get("period_seconds")).intValue(),
                          TotpAlgorithm.fromValue((String) c.get("algorithm")));
                  Instant time = Instant.ofEpochSecond(((Number) c.get("time")).longValue());
                  String code = (String) c.get("code");
                  assertEquals(code, Totp.generateCode(key(c), time, params));
                  TotpVerification verified = Totp.verify(key(c), Secret.of(code), time, 0, params);
                  assertTrue(verified.valid());
                  assertEquals(
                      Math.floorDiv(time.getEpochSecond(), params.periodSeconds()),
                      verified.matchedStep());
                }));
  }

  @Test
  void generatesFromABase32SecretWithTheDefaults() {
    assertEquals("282760", Totp.generateCode(BASE32, Instant.EPOCH, TotpParams.DEFAULTS));
    assertEquals(
        "282760",
        Totp.generateCode(Secret.of(" jbsw y3dp ehpk 3pxp=="), Instant.EPOCH, TotpParams.DEFAULTS));
  }

  @Test
  void verifiesWithinTheWindowAndPrefersTheNewestStep() {
    Instant now = Instant.ofEpochSecond(1_767_225_600L);
    long step = now.getEpochSecond() / 30;
    String previous = Totp.generateCode(BASE32, now.minusSeconds(30), TotpParams.DEFAULTS);
    String next = Totp.generateCode(BASE32, now.plusSeconds(30), TotpParams.DEFAULTS);
    assertEquals(
        new TotpVerification(true, step - 1), Totp.verify(BASE32, Secret.of(previous), now));
    assertEquals(TotpVerification.matched(step + 1), Totp.verify(BASE32, Secret.of(next), now));
    String twoBack = Totp.generateCode(BASE32, now.minusSeconds(60), TotpParams.DEFAULTS);
    if (!twoBack.equals(previous) && !twoBack.equals(next)) {
      assertFalse(Totp.verify(BASE32, Secret.of(twoBack), now).valid());
    }
    String spaced = next.substring(0, 3) + " " + next.substring(3);
    assertTrue(Totp.verify(BASE32, Secret.of(spaced), now, 1, TotpParams.DEFAULTS).valid());
  }

  @Test
  void neverChecksAStepBeforeZero() {
    String current = Totp.generateCode(BASE32, Instant.EPOCH, TotpParams.DEFAULTS);
    assertEquals(
        TotpVerification.matched(0), Totp.verify(BASE32, Secret.of(current), Instant.EPOCH));
  }

  @Test
  void refusesMalformedCodes() {
    Instant now = Instant.EPOCH;
    assertEquals(TotpVerification.invalid(), Totp.verify(BASE32, Secret.of("28276"), now));
    assertEquals(TotpVerification.invalid(), Totp.verify(BASE32, Secret.of("2827600"), now));
    assertEquals(TotpVerification.invalid(), Totp.verify(BASE32, Secret.of("28276a"), now));
    assertEquals(TotpVerification.invalid(), Totp.verify(BASE32, Secret.of("  "), now));
  }

  @Test
  void refusesBadParameters() {
    assertThrows(IllegalArgumentException.class, () -> new TotpParams(0, 30, TotpAlgorithm.SHA_1));
    assertThrows(IllegalArgumentException.class, () -> new TotpParams(6, 0, TotpAlgorithm.SHA_1));
    assertThrows(
        IllegalArgumentException.class,
        () -> Totp.verify(BASE32, Secret.of("123456"), Instant.EPOCH, -1, TotpParams.DEFAULTS));
    assertThrows(
        IllegalArgumentException.class,
        () -> Totp.generateCode(new byte[0], Instant.EPOCH, TotpParams.DEFAULTS));
    assertThrows(IllegalArgumentException.class, () -> TotpAlgorithm.fromValue("MD5"));
    assertThrows(IllegalArgumentException.class, () -> new TotpVerification(true, -1));
    assertThrows(IllegalArgumentException.class, () -> new TotpVerification(false, 3));
  }

  @Test
  void decodesBase32Leniently() {
    assertArrayEquals(
        "Hello!".getBytes(java.nio.charset.StandardCharsets.UTF_8),
        Totp.decodeSecret("jbswy3dpee"));
    assertArrayEquals(
        "Hello!".getBytes(java.nio.charset.StandardCharsets.UTF_8),
        Totp.decodeSecret("JBSWY3DPEE======"));
    assertThrows(IllegalArgumentException.class, () -> Totp.decodeSecret("JBSWY3DP1"));
    assertThrows(IllegalArgumentException.class, () -> Totp.decodeSecret("A"));
    assertThrows(IllegalArgumentException.class, () -> Base32.decode("ABC"));
    assertThrows(IllegalArgumentException.class, () -> Base32.decode("AB=CDEFG"));
  }

  @Test
  void roundTripsBase32() {
    for (int n = 0; n < 12; n++) {
      byte[] bytes = new byte[n];
      for (int i = 0; i < n; i++) {
        bytes[i] = (byte) (i * 37 + 11);
      }
      String encoded = Base32.encode(bytes);
      assertEquals(0, encoded.length() % 8);
      assertArrayEquals(bytes, Base32.decode(encoded));
    }
  }

  @Test
  void generatesA160BitSecret() {
    GeneratedTotpSecret generated = Totp.generateSecret();
    assertEquals(20, generated.secret().length);
    assertArrayEquals(generated.secret(), Totp.decodeSecret(generated.base32().expose()));
    assertEquals(32, generated.base32().expose().length());
    assertFalse(generated.toString().contains(generated.base32().expose()));
  }

  @Test
  void buildsTheOtpauthUri() {
    assertEquals(
        "otpauth://totp/Acme%20Co:a%2Bb%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme%20Co"
            + "&algorithm=SHA1&digits=6&period=30",
        Totp.otpauthUri(Secret.of("jbsw y3dp ehpk 3pxp"), "Acme Co", "a+b@example.com"));
    assertEquals(
        "otpauth://totp/%C3%A9t%C3%A9:%F0%9F%98%80-_.!~*'()?secret=JBSWY3DPEHPK3PXP&issuer="
            + "%C3%A9t%C3%A9&algorithm=SHA512&digits=8&period=60",
        Totp.otpauthUri(
            BASE32, "été", "😀-_.!~*'()", new TotpParams(8, 60, TotpAlgorithm.SHA_512)));
    assertThrows(
        IllegalArgumentException.class, () -> Totp.otpauthUri(Secret.of("JBSW&x=1"), "Acme", "a"));
    assertThrows(IllegalArgumentException.class, () -> Totp.otpauthUri(Secret.of("=="), "a", "b"));
    assertThrows(
        IllegalArgumentException.class, () -> Totp.otpauthUri(BASE32, "\uD83D", "account"));
  }
}
