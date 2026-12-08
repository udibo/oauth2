package com.udibo.oauth2.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Fixtures;
import com.udibo.oauth2.Secret;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class CryptoTest {
  /** conformance/vectors/seal.json. */
  @TestFactory
  Stream<DynamicTest> sealVectors() {
    Map<String, Object> file = Fixtures.vector("seal.json");
    SealKey key = SealKey.derive(Secret.of((String) file.get("secret")), (String) file.get("info"));
    return Fixtures.cases("seal.json", "open").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                "open: " + c.getOrDefault("name", "\"" + c.get("plaintext") + "\""),
                () -> {
                  String plaintext = (String) c.get("plaintext");
                  Optional<byte[]> opened = Seal.unseal(key, (String) c.get("sealed"));
                  if (plaintext == null) {
                    assertTrue(opened.isEmpty());
                    return;
                  }
                  assertEquals(plaintext, new String(opened.orElseThrow(), StandardCharsets.UTF_8));
                  String resealed = Seal.seal(key, plaintext.getBytes(StandardCharsets.UTF_8));
                  assertEquals(c.get("sealed").toString().length(), resealed.length());
                  assertArrayEquals(
                      plaintext.getBytes(StandardCharsets.UTF_8),
                      Seal.unseal(key, resealed).orElseThrow());
                }));
  }

  @Test
  void sealKeysArePerSecretAndLabel() {
    SealKey a = SealKey.derive(Secret.of("one"), "label");
    SealKey b = SealKey.derive("one".getBytes(StandardCharsets.UTF_8), "other");
    String sealed = Seal.seal(a, new byte[] {1, 2, 3});
    assertTrue(Seal.unseal(b, sealed).isEmpty());
    assertNotEquals(sealed, Seal.seal(a, new byte[] {1, 2, 3}));
    assertEquals("SealKey[REDACTED]", a.toString());
    assertThrows(IllegalArgumentException.class, () -> SealKey.derive(new byte[0], "x"));
    assertTrue(Seal.unseal(a, Crypto.base64urlEncode(new byte[20])).isEmpty());
  }

  @Test
  void base64urlMatchesTheJdkAndTheTypeScriptLeniency() {
    Random random = new Random(1);
    for (int n = 0; n < 70; n++) {
      byte[] bytes = new byte[n];
      random.nextBytes(bytes);
      String encoded = Crypto.base64urlEncode(bytes);
      assertEquals(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes), encoded);
      assertArrayEquals(bytes, Crypto.base64urlDecode(encoded));
      assertArrayEquals(
          bytes, Crypto.base64urlDecode(Base64.getUrlEncoder().encodeToString(bytes)));
    }
    assertArrayEquals(new byte[] {(byte) 0xFF}, Crypto.base64urlDecode("_x"));
    assertArrayEquals(new byte[] {105}, Crypto.base64urlDecode("aQ="));
    assertArrayEquals(new byte[] {105, -73}, Crypto.base64urlDecode("abc=="));
    assertThrows(IllegalArgumentException.class, () -> Crypto.base64urlDecode("a"));
    assertThrows(IllegalArgumentException.class, () -> Crypto.base64urlDecode("ab+c"));
    assertThrows(IllegalArgumentException.class, () -> Crypto.base64urlDecode("ab=c"));
    assertThrows(IllegalArgumentException.class, () -> Crypto.base64urlDecode("a==="));
  }

  @Test
  void helpers() {
    assertEquals(43, Crypto.randomToken().length());
    assertEquals(2, Crypto.randomToken(1).length());
    assertNotEquals(Crypto.randomToken(), Crypto.randomToken());
    assertThrows(IllegalArgumentException.class, () -> Crypto.randomToken(0));
    assertTrue(Crypto.timingSafeEqual("é", "é"));
    assertFalse(Crypto.timingSafeEqual("a", "ab"));
    assertEquals(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", Crypto.sha256Hex(""));
  }
}
