package com.udibo.oauth2.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Fixtures;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class JoseTest {
  @SuppressWarnings("unchecked")
  private static Map<String, Object> key(String kid) {
    return ((Map<String, Map<String, Object>>) Fixtures.vector("jws.json").get("keys")).get(kid);
  }

  /** conformance/vectors/jws.json sign cases: RS256 is deterministic. */
  @TestFactory
  @SuppressWarnings("unchecked")
  Stream<DynamicTest> jwsSignVectors() {
    return Fixtures.cases("jws.json", "sign").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                (String) c.get("name"),
                () -> {
                  Jwk.JwsKey signing = Jwk.importPrivate(key((String) c.get("key")));
                  String token =
                      Jws.sign(
                          (Map<String, Object>) c.get("header"),
                          (Map<String, Object>) c.get("payload"),
                          signing);
                  assertEquals(c.get("token"), token);
                }));
  }

  /**
   * conformance/vectors/jws.json verify cases, the JWS layer ({@code signature_valid}). The access
   * token reader's {@code accepted} column replays with the resource server (#739).
   */
  @TestFactory
  Stream<DynamicTest> jwsVerifyVectors() {
    Instant now =
        Instant.ofEpochSecond(((Number) Fixtures.vector("jws.json").get("now")).longValue());
    return Fixtures.cases("jws.json", "verify").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                (String) c.get("name"),
                () -> {
                  Jwk.JwsKey verifying = Jwk.importPublic(key((String) c.get("key")));
                  assertEquals(
                      c.get("signature_valid"),
                      Jws.verify((String) c.get("token"), verifying, now, Duration.ZERO)
                          .isPresent());
                }));
  }

  /** conformance/vectors/jwk-thumbprint.json. */
  @TestFactory
  @SuppressWarnings("unchecked")
  Stream<DynamicTest> thumbprintVectors() {
    return Fixtures.cases("jwk-thumbprint.json", "cases").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                (String) c.get("name"),
                () -> {
                  Map<String, Object> jwk = (Map<String, Object>) c.get("jwk");
                  if (Boolean.TRUE.equals(c.get("error"))) {
                    assertThrows(IllegalArgumentException.class, () -> Jwk.thumbprint(jwk));
                  } else {
                    assertEquals(c.get("thumbprint"), Jwk.thumbprint(jwk));
                  }
                }));
  }

  @Test
  void signAndVerifyEs256() {
    Jwk.JwsKey signing = Jwk.importPrivate(key("es256-a"));
    Jwk.JwsKey verifying = Jwk.importPublic(key("es256-a"));
    Jwk.JwsKey other = Jwk.importPublic(key("es256-b"));
    Map<String, Object> header = new LinkedHashMap<>(Map.of("alg", "ES256"));
    String token = Jws.sign(header, Map.of("sub", "user-1"), signing);
    Instant now = Instant.ofEpochSecond(1000);
    Jws.Verified verified = Jws.verify(token, verifying, now, Duration.ZERO).orElseThrow();
    assertEquals("user-1", verified.payload().get("sub"));
    assertFalse(Jws.verify(token, other, now, Duration.ZERO).isPresent());
    assertFalse(Jws.verify(token, signing, now, Duration.ZERO).isPresent());
    assertThrows(
        IllegalArgumentException.class, () -> Jws.sign(Map.of("alg", "RS256"), Map.of(), signing));
    assertThrows(IllegalArgumentException.class, () -> Jws.sign(header, Map.of(), verifying));
    String crit = Jws.sign(Map.of("alg", "ES256", "crit", List.of("x")), Map.of(), signing);
    assertFalse(Jws.verify(crit, verifying, now, Duration.ZERO).isPresent());
    String expired = Jws.sign(header, Map.of("exp", 1000), signing);
    assertFalse(Jws.verify(expired, verifying, now, Duration.ZERO).isPresent());
    assertTrue(Jws.verify(expired, verifying, now, Duration.ofSeconds(1)).isPresent());
    Map<String, Object> nullExp = new HashMap<>();
    nullExp.put("exp", null);
    assertFalse(
        Jws.verify(Jws.sign(header, nullExp, signing), verifying, now, Duration.ZERO).isPresent());
    assertFalse(Jws.verify("a.b.c.d", verifying, now, Duration.ZERO).isPresent());
    assertFalse(Jws.verify("e30.e30.AAAA", verifying, now, Duration.ZERO).isPresent());
  }

  @Test
  void jwkImportRefusals() {
    Map<String, Object> es = new HashMap<>(key("es256-a"));
    es.put("alg", "RS256");
    assertThrows(IllegalArgumentException.class, () -> Jwk.importPublic(es));
    Map<String, Object> offCurve = new HashMap<>(key("es256-a"));
    offCurve.put("y", key("es256-b").get("y"));
    assertThrows(IllegalArgumentException.class, () -> Jwk.importPublic(offCurve));
    Map<String, Object> shortX = new HashMap<>(key("es256-a"));
    shortX.put("x", "AAAA");
    assertThrows(IllegalArgumentException.class, () -> Jwk.importPublic(shortX));
    Map<String, Object> p384 = new HashMap<>(key("es256-a"));
    p384.put("crv", "P-384");
    p384.remove("alg");
    assertThrows(IllegalArgumentException.class, () -> Jwk.importPublic(p384));
    assertThrows(IllegalArgumentException.class, () -> Jwk.importPublic(Map.of("kty", "oct")));
    Map<String, Object> kidNumber = new HashMap<>(key("es256-a"));
    kidNumber.put("kid", 1);
    assertThrows(IllegalArgumentException.class, () -> Jwk.importPublic(kidNumber));
    Map<String, Object> zeroD = new HashMap<>(key("es256-a"));
    zeroD.put("d", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    assertThrows(IllegalArgumentException.class, () -> Jwk.importPrivate(zeroD));
    Map<String, Object> noAlg = new HashMap<>(key("rs256-a"));
    noAlg.remove("alg");
    assertEquals("RS256", Jwk.importPublic(noAlg).alg());
    Map<String, Object> emptyE = new HashMap<>(key("rs256-a"));
    emptyE.put("e", "");
    assertThrows(IllegalArgumentException.class, () -> Jwk.importPublic(emptyE));
    Map<String, Object> evenE = new HashMap<>(key("rs256-a"));
    evenE.put("e", "Ag");
    assertThrows(IllegalArgumentException.class, () -> Jwk.importPublic(evenE));
  }

  @Test
  void smallRsaKeysAreRefused() throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(1024);
    RSAPublicKey small = (RSAPublicKey) generator.generateKeyPair().getPublic();
    Map<String, Object> jwk =
        Map.of(
            "kty",
            "RSA",
            "n",
            com.udibo.oauth2.crypto.Crypto.base64urlEncode(unsigned(small.getModulus())),
            "e",
            "AQAB");
    assertThrows(IllegalArgumentException.class, () -> Jwk.importPublic(jwk));
  }

  private static byte[] unsigned(BigInteger n) {
    byte[] bytes = n.toByteArray();
    return bytes[0] == 0 ? java.util.Arrays.copyOfRange(bytes, 1, bytes.length) : bytes;
  }

  @Test
  void strictBase64Url() {
    assertEquals(1, Base64Url.decodeStrict("AA").length);
    assertThrows(IllegalArgumentException.class, () -> Base64Url.decodeStrict("AA=="));
    assertThrows(IllegalArgumentException.class, () -> Base64Url.decodeStrict("AB"));
    assertThrows(IllegalArgumentException.class, () -> Base64Url.decodeStrict("A+"));
  }

  @Test
  void jsonIsStrict() {
    assertEquals(Map.of("a", 1L), Json.parse("{\"a\":1}"));
    assertEquals(new BigInteger("18446744073709551616"), Json.parse("18446744073709551616"));
    assertEquals(new BigDecimal("1.5"), Json.parse("1.5"));
    assertNull(Json.parse("null"));
    assertEquals(List.of(true, false), Json.parse("[true,false]"));
    for (String bad : List.of("{\"a\":1,\"a\":2}", "{} {}", "", "{", "[1,]", "'a'")) {
      assertThrows(Json.JsonException.class, () -> Json.parse(bad), bad);
    }
    assertThrows(Json.JsonException.class, () -> Json.parse("[".repeat(65) + "]".repeat(65)));
    assertThrows(
        Json.JsonException.class,
        () -> Json.parseObject("[]".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
    assertThrows(Json.JsonException.class, () -> Json.parse(new byte[] {'"', (byte) 0xC3, '"'}));
  }

  @Test
  void jsonWritesLikeJavaScript() {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("s", "a\"b\\c\n\t\b\f\r\u0001é\ud83d\udd10\ud800");
    map.put("n", List.of(1, 2L, new BigInteger("18446744073709551616"), new BigDecimal("1e400")));
    map.put("b", true);
    map.put("z", null);
    assertEquals(
        "{\"s\":\"a\\\"b\\\\c\\n\\t\\b\\f\\r\\u0001é\ud83d\udd10\\ud800\","
            + "\"n\":[1,2,18446744073709551616,1E+400],\"b\":true,\"z\":null}",
        Json.write(map));
    assertEquals("\"\\udc00a\"", Json.write("\udc00a"));
    assertThrows(IllegalArgumentException.class, () -> Json.write(1.5d));
    assertThrows(IllegalArgumentException.class, () -> Json.write(Map.of(1, 2)));
  }
}
