package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.internal.Json;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class SigningKeyTest {
  private static final boolean ML_DSA = mlDsaAvailable();

  private static boolean mlDsaAvailable() {
    try {
      java.security.KeyFactory.getInstance("ML-DSA");
      return true;
    } catch (java.security.NoSuchAlgorithmException e) {
      return false;
    }
  }

  private static void assumeSupported(SigningAlgorithm alg) {
    assumeTrue(!alg.keyType().equals("AKP") || ML_DSA, "no ML-DSA provider");
  }

  private static Map<String, @Nullable Object> json(Secret secret) {
    return Json.parseObject(secret.expose().getBytes(StandardCharsets.UTF_8));
  }

  private static Map<String, @Nullable Object> header(String jwt) {
    return Json.parseObject(Crypto.base64urlDecode(jwt.split("\\.", -1)[0]));
  }

  @ParameterizedTest
  @EnumSource(SigningAlgorithm.class)
  void signsAJwtThatVerifiesAgainstThePublishedJwk(SigningAlgorithm alg) {
    assumeSupported(alg);
    SigningKey key = SigningKey.generate(alg);
    String jwt = key.signJwt(Map.of("sub", "user-1", "name", "Zoë 🌍"), Map.of());
    Map<String, @Nullable Object> payload =
        SigningKey.verifyJwt(jwt, key.publicJwk()).orElseThrow();
    assertEquals("user-1", payload.get("sub"));
    assertEquals("Zoë 🌍", payload.get("name"));
    assertEquals(List.of("alg", "typ", "kid"), List.copyOf(header(jwt).keySet()));
    assertEquals(alg.value(), header(jwt).get("alg"));
    assertEquals(key.kid(), header(jwt).get("kid"));
    assertEquals(alg, key.alg());
  }

  @ParameterizedTest
  @EnumSource(SigningAlgorithm.class)
  void roundTripsThroughExportAndImport(SigningAlgorithm alg) {
    assumeSupported(alg);
    SigningKey key = SigningKey.generate(alg);
    SigningKey loaded = SigningKey.fromJwk(key.exportJwk());
    assertEquals(key.kid(), loaded.kid());
    assertEquals(alg, loaded.alg());
    assertEquals(key.publicJwk(), loaded.publicJwk());
    String jwt = loaded.signJwt(Map.of("a", 1), Map.of());
    assertTrue(SigningKey.verifyJwt(jwt, key.publicJwk()).isPresent());
  }

  @ParameterizedTest
  @EnumSource(SigningAlgorithm.class)
  void publishesOnlyPublicMaterial(SigningAlgorithm alg) {
    assumeSupported(alg);
    SigningKey key = SigningKey.generate(alg);
    Set<String> expected =
        switch (alg) {
          case ES256 -> Set.of("kty", "crv", "x", "y", "kid", "alg", "use");
          case RS256 -> Set.of("kty", "n", "e", "kid", "alg", "use");
          default -> Set.of("kty", "pub", "kid", "alg", "use");
        };
    assertEquals(expected, key.publicJwk().keySet());
    assertEquals("sig", key.publicJwk().get("use"));
    assertEquals(alg.value(), key.publicJwk().get("alg"));
  }

  @Test
  void neverPrintsThePrivateKey() {
    SigningKey key = SigningKey.generate(SigningAlgorithm.ES256);
    String d = (String) json(key.exportJwk()).get("d");
    assertEquals("SigningKey[kid=" + key.kid() + ", alg=ES256]", key.toString());
    assertEquals(Secret.PLACEHOLDER, key.exportJwk().toString());
    assertFalse(String.valueOf(List.of(key)).contains(String.valueOf(d)));
  }

  @Test
  void rejectsATamperedTokenAndAWrongKey() {
    SigningKey key = SigningKey.generate(SigningAlgorithm.ES256);
    SigningKey other = SigningKey.generate(SigningAlgorithm.ES256);
    String jwt = key.signJwt(Map.of("sub", "a"), Map.of());
    String[] parts = jwt.split("\\.", -1);
    String forged =
        parts[0]
            + "."
            + Crypto.base64urlEncode("{\"sub\":\"b\"}".getBytes(StandardCharsets.UTF_8))
            + "."
            + parts[2];
    assertTrue(SigningKey.verifyJwt(forged, key.publicJwk()).isEmpty());
    assertTrue(SigningKey.verifyJwt(jwt, other.publicJwk()).isEmpty());
    assertTrue(SigningKey.verifyJwt("not.a.jwt", key.publicJwk()).isEmpty());
    assertTrue(SigningKey.verifyJwt(jwt, Map.of("kty", "oct")).isEmpty());
  }

  @Test
  void rejectsAnExpiredTokenUnlessAskedToIgnoreExpiration() {
    SigningKey key = SigningKey.generate(SigningAlgorithm.ES256);
    Clock clock = Clock.fixed(Instant.ofEpochSecond(2_000), ZoneOffset.UTC);
    String jwt = key.signJwt(Map.of("exp", 1_000), Map.of());
    assertTrue(SigningKey.verifyJwt(jwt, key.publicJwk()).isEmpty());
    assertTrue(SigningKey.verifyJwt(jwt, key.publicJwk(), clock, false).isEmpty());
    assertTrue(SigningKey.verifyJwt(jwt, key.publicJwk(), clock, true).isPresent());
    String live = key.signJwt(Map.of("exp", 2_001), Map.of());
    assertTrue(SigningKey.verifyJwt(live, key.publicJwk(), clock, false).isPresent());
    assertTrue(SigningKey.verifyJwt(key.signJwt(Map.of(), Map.of()), key.publicJwk()).isPresent());
  }

  @Test
  void letsTheHeaderAddMembersButNeverChangeAlg() {
    SigningKey key = SigningKey.generate(SigningAlgorithm.ES256);
    Map<String, Object> extra = new LinkedHashMap<>();
    extra.put("typ", "at+jwt");
    extra.put("alg", "none");
    extra.put("x5t", "t");
    String jwt = key.signJwt(Map.of(), extra);
    assertEquals(List.of("alg", "typ", "kid", "x5t"), List.copyOf(header(jwt).keySet()));
    assertEquals("at+jwt", header(jwt).get("typ"));
    assertEquals("ES256", header(jwt).get("alg"));
  }

  @Test
  void givesAKidlessJwkItsThumbprintOnEveryImport() {
    Map<String, @Nullable Object> jwk =
        new HashMap<>(json(SigningKey.generate(SigningAlgorithm.ES256).exportJwk()));
    jwk.remove("kid");
    SigningKey first = SigningKey.fromJwk(jwk);
    SigningKey second = SigningKey.fromJwk(jwk);
    assertEquals(first.kid(), second.kid());
    assertEquals(com.udibo.oauth2.internal.Jwk.thumbprint(jwk), first.kid());
  }

  @Test
  void keepsTheKidAJwkSets() {
    Map<String, @Nullable Object> jwk =
        new HashMap<>(json(SigningKey.generate(SigningAlgorithm.ES256).exportJwk()));
    jwk.put("kid", "boot-key");
    assertEquals("boot-key", SigningKey.fromJwk(jwk).kid());
    jwk.put("kid", 7);
    assertThrows(IllegalArgumentException.class, () -> SigningKey.fromJwk(jwk));
  }

  @Test
  void readsAnRsaJwkWithNoAlgAsRs256() {
    Map<String, @Nullable Object> jwk =
        new HashMap<>(json(SigningKey.generate(SigningAlgorithm.RS256).exportJwk()));
    jwk.remove("alg");
    jwk.remove("kid");
    SigningKey key = SigningKey.fromJwk(jwk);
    assertEquals(SigningAlgorithm.RS256, key.alg());
    assertEquals(com.udibo.oauth2.internal.Jwk.thumbprint(jwk), key.kid());
  }

  @Test
  void refusesAJwkWhoseAlgDoesNotFitItsKeyType() {
    Map<String, @Nullable Object> jwk =
        new HashMap<>(json(SigningKey.generate(SigningAlgorithm.ES256).exportJwk()));
    jwk.put("alg", "RS256");
    IllegalArgumentException e =
        assertThrows(IllegalArgumentException.class, () -> SigningKey.fromJwk(jwk));
    assertEquals("a RS256 signing key must be a RSA JWK", e.getMessage());
    jwk.put("alg", "HS256");
    assertThrows(IllegalArgumentException.class, () -> SigningKey.fromJwk(jwk));
    jwk.put("alg", 5);
    assertThrows(IllegalArgumentException.class, () -> SigningKey.fromJwk(jwk));
    assertTrue(SigningKey.verifyJwt("a.b.c", jwk).isEmpty());
  }

  @Test
  void refusesAnRsaKeyShorterThan2048Bits() {
    Map<String, @Nullable Object> jwk =
        new HashMap<>(json(SigningKey.generate(SigningAlgorithm.RS256).exportJwk()));
    jwk.put("n", Crypto.base64urlEncode(new byte[128]));
    IllegalArgumentException e =
        assertThrows(IllegalArgumentException.class, () -> SigningKey.fromJwk(jwk));
    assertEquals("an RS256 signing key needs a modulus of at least 2048 bits", e.getMessage());
    jwk.put("n", "!!");
    assertThrows(IllegalArgumentException.class, () -> SigningKey.fromJwk(jwk));
    jwk.remove("n");
    assertThrows(IllegalArgumentException.class, () -> SigningKey.fromJwk(jwk));
  }

  @Test
  void refusesAKeyWhosePublicHalfDoesNotMatch() {
    Map<String, @Nullable Object> jwk =
        new HashMap<>(json(SigningKey.generate(SigningAlgorithm.ES256).exportJwk()));
    Map<String, @Nullable Object> other =
        json(SigningKey.generate(SigningAlgorithm.ES256).exportJwk());
    jwk.put("x", other.get("x"));
    jwk.put("y", other.get("y"));
    IllegalArgumentException e =
        assertThrows(IllegalArgumentException.class, () -> SigningKey.fromJwk(jwk));
    assertEquals(
        "the ES256 signing key's public half does not verify its own signature", e.getMessage());
  }

  @Test
  void refusesAJwkThatDoesNotImport() {
    Map<String, @Nullable Object> jwk =
        new HashMap<>(json(SigningKey.generate(SigningAlgorithm.ES256).exportJwk()));
    jwk.remove("d");
    assertThrows(IllegalArgumentException.class, () -> SigningKey.fromJwk(jwk));
    assertThrows(IllegalArgumentException.class, () -> SigningKey.fromJwk(Secret.of("[1]")));
    assertThrows(IllegalArgumentException.class, () -> SigningKey.fromJwk(Secret.of("{")));
  }

  @Test
  void doesNotVerifyAcrossAlgorithms() {
    SigningKey ec = SigningKey.generate(SigningAlgorithm.ES256);
    SigningKey rsa = SigningKey.generate(SigningAlgorithm.RS256);
    assertTrue(SigningKey.verifyJwt(ec.signJwt(Map.of(), Map.of()), rsa.publicJwk()).isEmpty());
    assertTrue(SigningKey.verifyJwt(rsa.signJwt(Map.of(), Map.of()), ec.publicJwk()).isEmpty());
    Map<String, Object> mislabeled = new HashMap<>(rsa.publicJwk());
    mislabeled.remove("alg");
    assertTrue(
        SigningKey.verifyJwt(rsa.signJwt(Map.of(), Map.of()), mislabeled).isPresent(),
        "an RSA JWK with no alg is RS256");
  }

  @Test
  void namesMlDsaRuntimeNeedsBelowJdk24() {
    assumeTrue(!ML_DSA);
    IllegalArgumentException e =
        assertThrows(
            IllegalArgumentException.class, () -> SigningKey.generate(SigningAlgorithm.ML_DSA_44));
    assertEquals("ML-DSA-44 signing needs JDK 24 or later", e.getMessage());
  }

  @Test
  void parsesAlgorithmNames() {
    for (SigningAlgorithm alg : SigningAlgorithm.values()) {
      assertEquals(alg, SigningAlgorithm.fromValue(alg.value()).orElseThrow());
      assertEquals(alg.value(), alg.toString());
    }
    assertTrue(SigningAlgorithm.fromValue("HS256").isEmpty());
    assertNotEquals(SigningAlgorithm.ES256.keyType(), SigningAlgorithm.RS256.keyType());
  }
}
