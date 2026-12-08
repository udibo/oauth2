package com.udibo.oauth2.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class KeysTest {
  @ParameterizedTest
  @ValueSource(strings = {"ES256", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
  void generatedKeysSignAndVerify(String alg) {
    assumeTrue(!alg.startsWith("ML-DSA") || MlDsa.isAvailable(), "ML-DSA needs JDK 24+");
    Map<String, Object> jwk = Keys.generate(alg);
    assertEquals(alg, jwk.get("alg"));
    Map<String, Object> pub = Keys.publicJwk(jwk);
    assertEquals("sig", pub.get("use"));
    assertFalse(pub.containsKey("d") || pub.containsKey("priv") || pub.containsKey("p"));
    assertEquals(Jwk.thumbprint(jwk), Jwk.thumbprint(pub));
    Map<String, Object> header = new LinkedHashMap<>();
    header.put("alg", alg);
    header.put("kid", jwk.get("kid"));
    String token = Jws.sign(header, Map.of("sub", "user-1"), Jwk.importPrivate(jwk));
    Instant now = Instant.ofEpochSecond(1000);
    assertTrue(Jws.verify(token, Jwk.importPublic(pub), now, Duration.ZERO).isPresent());
    Map<String, Object> other = Keys.publicJwk(Keys.generate(alg));
    assertFalse(Jws.verify(token, Jwk.importPublic(other), now, Duration.ZERO).isPresent());
    // Reimporting the private JWK gives the same key.
    String again = Jws.sign(header, Map.of("sub", "user-2"), Jwk.importPrivate(Map.copyOf(jwk)));
    assertTrue(Jws.verify(again, Jwk.importPublic(pub), now, Duration.ZERO).isPresent());
  }

  @Test
  void mlDsaIsRefusedBelowJdk24() {
    assumeFalse(MlDsa.isAvailable());
    IllegalArgumentException e =
        assertThrows(IllegalArgumentException.class, () -> Keys.generate("ML-DSA-44"));
    assertTrue(e.getMessage().contains("JDK 24"), e.getMessage());
    Map<String, Object> akp = Map.of("kty", "AKP", "alg", "ML-DSA-44", "pub", "AAAA");
    assertThrows(IllegalArgumentException.class, () -> Jwk.importPublic(akp));
  }

  @Test
  void akpKeysAreChecked() {
    assertThrows(IllegalArgumentException.class, () -> Keys.generate("HS256"));
    assertThrows(
        IllegalArgumentException.class, () -> Jwk.importPublic(Map.of("kty", "AKP", "pub", "A")));
    assertThrows(
        IllegalArgumentException.class,
        () -> Jwk.importPublic(Map.of("kty", "AKP", "alg", "ES256", "pub", "A")));
    assumeTrue(MlDsa.isAvailable());
    Map<String, Object> jwk = new HashMap<>(Keys.generate("ML-DSA-44"));
    jwk.put("alg", "ML-DSA-65");
    assertThrows(IllegalArgumentException.class, () -> Jwk.importPublic(jwk));
    Map<String, Object> shortSeed = new HashMap<>(Keys.generate("ML-DSA-44"));
    shortSeed.put("priv", "AAAA");
    assertThrows(IllegalArgumentException.class, () -> Jwk.importPrivate(shortSeed));
  }
}
