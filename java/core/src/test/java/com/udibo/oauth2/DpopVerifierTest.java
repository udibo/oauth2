package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

/** DPoP proof verification (RFC 9449). */
class DpopVerifierTest {
  private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
  private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
  private static final String URL = "https://api.example/things?id=1";

  @SuppressWarnings("unchecked")
  private static Map<String, Object> privateKey() {
    return new LinkedHashMap<>(
        (Map<String, Object>)
            ((Map<String, Object>) Fixtures.vector("jws.json").get("keys")).get("es256-a"));
  }

  private static Map<String, Object> publicKey() {
    Map<String, Object> jwk = privateKey();
    jwk.remove("d");
    jwk.remove("kid");
    jwk.remove("alg");
    return jwk;
  }

  private final DpopKey key = DpopKey.fromJwk(privateKey());

  private DpopVerifier verifier() {
    return DpopVerifier.builder()
        .clock(CLOCK)
        .replayStore(MemoryDpopReplayStore.builder().clock(CLOCK).build())
        .build();
  }

  private static DpopVerifier.Target target(@Nullable String access) {
    return new DpopVerifier.Target("GET", URL, Secret.ofNullable(access), null);
  }

  private static String craft(Map<String, ?> header, Map<String, ?> claims) {
    return Jws.sign(header, claims, Jwk.importPrivate(privateKey()));
  }

  private static Map<String, Object> header() {
    Map<String, Object> header = new LinkedHashMap<>();
    header.put("typ", "dpop+jwt");
    header.put("alg", "ES256");
    header.put("jwk", publicKey());
    return header;
  }

  private static Map<String, Object> claims() {
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("jti", "p1");
    claims.put("htm", "GET");
    claims.put("htu", "https://API.example:443/things");
    claims.put("iat", NOW.getEpochSecond());
    return claims;
  }

  private void refused(String proof, DpopVerifier.Target target) {
    OAuth2Exception e = assertThrows(OAuth2Exception.class, () -> verifier().verify(proof, target));
    assertEquals(ErrorCode.Standard.INVALID_DPOP_PROOF, e.code());
  }

  @Test
  void acceptsAProofOnceAndReportsItsKey() throws Exception {
    DpopVerifier verifier = verifier();
    String proof = key.proof("GET", URL, Secret.of("at"), null, CLOCK);
    DpopProof verified =
        verifier.verify(
            proof, new DpopVerifier.Target("GET", URL, Secret.of("at"), key.thumbprint()));
    assertEquals(key.thumbprint(), verified.thumbprint());
    assertEquals(
        Map.of("kty", "EC", "crv", "P-256", "x", publicKey().get("x"), "y", publicKey().get("y")),
        verified.publicJwk());
    OAuth2Exception replayed =
        assertThrows(OAuth2Exception.class, () -> verifier.verify(proof, target("at")));
    assertEquals(ErrorCode.Standard.INVALID_DPOP_PROOF, replayed.code());
    assertEquals(
        key.thumbprint(), verifier().verify(craft(header(), claims()), target(null)).thumbprint());
    assertTrue(verifier.toString().contains("DpopVerifier"));
  }

  @Test
  void refusesProofsBoundToSomethingElse() throws Exception {
    refused(key.proof("POST", URL, null, null, CLOCK), target(null));
    refused(key.proof("GET", "https://api.example/other", null, null, CLOCK), target(null));
    refused(key.proof("GET", URL, Secret.of("other"), null, CLOCK), target("at"));
    refused(key.proof("GET", URL, null, null, CLOCK), target("at"));
    refused(
        key.proof("GET", URL, null, null, CLOCK),
        new DpopVerifier.Target("GET", URL, null, "someone-else"));
    refused(
        key.proof("GET", URL, null, null, Clock.fixed(NOW.minusSeconds(61), ZoneOffset.UTC)),
        target(null));
    refused(
        key.proof("GET", URL, null, null, Clock.fixed(NOW.plusSeconds(6), ZoneOffset.UTC)),
        target(null));
    verifier()
        .verify(
            key.proof("GET", URL, null, null, Clock.fixed(NOW.minusSeconds(60), ZoneOffset.UTC)),
            target(null));
  }

  @Test
  void refusesMalformedProofs() {
    List<Map<String, Object>> headers = new java.util.ArrayList<>();
    for (String change : List.of("typ", "crit", "b64", "jwk", "kty", "crv", "d", "k")) {
      Map<String, Object> h = header();
      @SuppressWarnings("unchecked")
      Map<String, Object> jwk = new LinkedHashMap<>((Map<String, Object>) h.get("jwk"));
      switch (change) {
        case "typ" -> h.put("typ", "jwt");
        case "crit" -> h.put("crit", List.of("htm"));
        case "b64" -> h.put("b64", false);
        case "jwk" -> h.put("jwk", "key");
        case "kty" -> jwk.put("kty", "RSA");
        case "crv" -> jwk.put("crv", "P-384");
        case "d" -> jwk.put("d", privateKey().get("d"));
        default -> jwk.put("k", "c2VjcmV0");
      }
      if (!change.equals("jwk")) {
        h.put("jwk", jwk);
      }
      headers.add(h);
    }
    for (Map<String, Object> h : headers) {
      refused(craft(h, claims()), target(null));
    }
    Map<String, Object> none = header();
    none.put("alg", "none");
    refused(
        com.udibo.oauth2.crypto.Crypto.base64urlEncode(
                com.udibo.oauth2.internal.Json.write(none)
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8))
            + "."
            + com.udibo.oauth2.crypto.Crypto.base64urlEncode(
                com.udibo.oauth2.internal.Json.write(claims())
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8))
            + ".",
        target(null));
    Map<String, Object> offCurve = header();
    Map<String, Object> bad = publicKey();
    bad.put("x", "AAAA");
    offCurve.put("jwk", bad);
    refused(craft(offCurve, claims()), target(null));
    Map<String, Object> wrongAlg = header();
    Map<String, Object> rsAlg = publicKey();
    rsAlg.put("alg", "ES384");
    wrongAlg.put("jwk", rsAlg);
    refused(craft(wrongAlg, claims()), target(null));
    for (String claim : List.of("jti", "iat", "htu", "htm")) {
      Map<String, Object> c = claims();
      c.remove(claim);
      refused(craft(header(), c), target(null));
    }
    Map<String, Object> longId = claims();
    longId.put("jti", "j".repeat(257));
    refused(craft(header(), longId), target(null));
    Map<String, Object> badHtu = claims();
    badHtu.put("htu", "ftp://api.example/things");
    refused(craft(header(), badHtu), target(null));
    String valid = craft(header(), claims());
    int at = valid.lastIndexOf('.') + 10;
    char flipped = valid.charAt(at) == 'A' ? 'B' : 'A';
    refused(valid.substring(0, at) + flipped + valid.substring(at + 1), target(null));
    refused("a.b", target(null));
    refused("!!.e30.sig", target(null));
    refused("x".repeat(8193), target(null));
    assertThrows(
        IllegalArgumentException.class,
        () -> verifier().verify(valid, new DpopVerifier.Target("GET", "ftp://x", null, null)));
    assertThrows(
        IllegalArgumentException.class, () -> new DpopVerifier.Target("", URL, null, null));
  }

  @Test
  void aNoncePolicyChallengesAndAccepts() throws Exception {
    AtomicReference<@Nullable String> seen = new AtomicReference<>();
    DpopVerifier verifier =
        DpopVerifier.builder()
            .clock(CLOCK)
            .replayStore(MemoryDpopReplayStore.builder().clock(CLOCK).build())
            .maxAge(Duration.ofSeconds(30))
            .maxFuture(Duration.ZERO)
            .noncePolicy(nonce -> {
              seen.set(nonce);
              return "n1".equals(nonce) ? null : "n1";
            })
            .build();
    OAuth2Exception challenge =
        assertThrows(
            OAuth2Exception.class,
            () -> verifier.verify(key.proof("GET", URL, null, null, CLOCK), target(null)));
    assertEquals(ErrorCode.Standard.USE_DPOP_NONCE, challenge.code());
    assertEquals("n1", challenge.headers().firstValue("DPoP-Nonce").orElseThrow());
    verifier.verify(key.proof("GET", URL, null, "n1", CLOCK), target(null));
    assertEquals("n1", seen.get());
    DpopVerifier broken =
        DpopVerifier.builder()
            .replayStore((k, e) -> true)
            .clock(CLOCK)
            .noncePolicy(n -> "a\nb")
            .build();
    assertThrows(
        IllegalStateException.class,
        () -> broken.verify(key.proof("GET", URL, null, null, CLOCK), target(null)));
  }

  @Test
  void theReplayStoreIsCheckedLast() throws Exception {
    AtomicReference<String> spent = new AtomicReference<>();
    AtomicReference<Instant> until = new AtomicReference<>();
    DpopVerifier verifier =
        DpopVerifier.builder()
            .clock(CLOCK)
            .replayStore((k, expiresAt) -> {
              spent.set(k);
              until.set(expiresAt);
              return false;
            })
            .build();
    assertThrows(
        OAuth2Exception.class, () -> verifier.verify(craft(header(), claims()), target(null)));
    assertEquals(key.thumbprint() + ":p1", spent.get());
    assertEquals(NOW.plusSeconds(120), until.get());
    assertThrows(IllegalArgumentException.class, () -> DpopVerifier.builder().build());
    assertThrows(
        IllegalArgumentException.class,
        () ->
            DpopVerifier.builder()
                .replayStore((k, e) -> true)
                .maxAge(Duration.ofSeconds(-1))
                .build());
  }

  @Test
  void theMemoryStoreFailsClosedWhenFull() {
    MemoryDpopReplayStore store =
        MemoryDpopReplayStore.builder().clock(CLOCK).maxEntries(2).build();
    assertTrue(store.spend("a", NOW.plusSeconds(10)));
    assertTrue(store.spend("b", NOW.minusSeconds(1)));
    assertTrue(store.spend("c", NOW.plusSeconds(10)), "an expired record makes room");
    assertEquals(false, store.spend("d", NOW.plusSeconds(10)));
    assertEquals(false, store.spend("a", NOW.plusSeconds(10)));
    assertThrows(
        IllegalArgumentException.class, () -> MemoryDpopReplayStore.builder().maxEntries(0));
    assertEquals("MemoryDpopReplayStore", store.toString());
  }
}
