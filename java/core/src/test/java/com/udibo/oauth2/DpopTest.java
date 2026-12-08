package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import com.udibo.oauth2.internal.Keys;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class DpopTest {
  private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
  private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
  private static final String ISSUER = "https://as.example";

  private static Jws.Verified verify(DpopKey key, String proof) {
    return Jws.verify(proof, Jwk.importPublic(key.publicJwk()), NOW, Duration.ZERO).orElseThrow();
  }

  @Test
  void signsVerifiableProofs() {
    DpopKey key = DpopKey.generate();
    Jws.Verified proof =
        verify(
            key,
            key.proof(
                "POST", "https://RS.example:443/api/x?q=1#f", Secret.of("access-1"), "n-1", CLOCK));
    assertEquals("dpop+jwt", proof.header().get("typ"));
    assertEquals("ES256", proof.header().get("alg"));
    assertEquals(key.publicJwk(), proof.header().get("jwk"));
    assertEquals("POST", proof.payload().get("htm"));
    assertEquals("https://rs.example/api/x", proof.payload().get("htu"));
    assertEquals(NOW.getEpochSecond(), proof.payload().get("iat"));
    assertEquals("n-1", proof.payload().get("nonce"));
    assertEquals(DpopKey.accessTokenHash(Secret.of("access-1")), proof.payload().get("ath"));
    assertEquals(43, ((String) proof.payload().get("ath")).length());
    Jws.Verified bare = verify(key, key.proof("GET", "http://rs.example:8080", null, null, CLOCK));
    assertEquals("http://rs.example:8080/", bare.payload().get("htu"));
    assertNull(bare.payload().get("ath"));
    assertNull(bare.payload().get("nonce"));
    assertNotEquals(proof.payload().get("jti"), bare.payload().get("jti"));
    assertEquals(Jwk.thumbprint(key.publicJwk()), key.thumbprint());
    assertEquals(
        Map.of(
            "kty",
            "EC",
            "crv",
            "P-256",
            "x",
            key.publicJwk().get("x"),
            "y",
            key.publicJwk().get("y")),
        key.publicJwk());
  }

  @Test
  void importsAPrivateJwk() {
    Map<String, Object> jwk = Keys.generate("ES256");
    DpopKey key = DpopKey.fromJwk(jwk);
    assertEquals(Jwk.thumbprint(Keys.publicJwk(jwk)), key.thumbprint());
    assertFalse(key.toString().contains(String.valueOf(jwk.get("d"))));
    assertTrue(key.toString().contains(key.thumbprint()));
    Map<String, Object> noAlg = new LinkedHashMap<>(jwk);
    noAlg.remove("alg");
    assertEquals(key.thumbprint(), DpopKey.fromJwk(noAlg).thumbprint());
    assertThrows(IllegalArgumentException.class, () -> DpopKey.fromJwk(Keys.generate("RS256")));
    Map<String, Object> wrongAlg = new LinkedHashMap<>(jwk);
    wrongAlg.put("alg", "ES384");
    assertThrows(IllegalArgumentException.class, () -> DpopKey.fromJwk(wrongAlg));
    Map<String, Object> wrongCurve = new LinkedHashMap<>(jwk);
    wrongCurve.put("crv", "P-384");
    assertThrows(IllegalArgumentException.class, () -> DpopKey.fromJwk(wrongCurve));
    assertThrows(IllegalArgumentException.class, () -> DpopKey.fromJwk(key.publicJwk()));
  }

  @Test
  void refusesBadTargets() {
    DpopKey key = DpopKey.generate();
    for (String target :
        new String[] {
          "ftp://rs.example/",
          "https://u@rs.example/",
          "https:///x",
          "https://rs.example\\x",
          "nope ^"
        }) {
      assertThrows(
          IllegalArgumentException.class,
          () -> key.proof("GET", target, null, null, CLOCK),
          target);
    }
    assertThrows(
        IllegalArgumentException.class,
        () -> key.proof("", "https://rs.example/", null, null, CLOCK));
  }

  /** Answers each request with the next queued response. */
  private static final class Queue implements HttpTransport {
    final Deque<HttpResponse> responses = new ArrayDeque<>();
    final List<HttpRequest> sent = new ArrayList<>();

    Queue then(int status, String body, String... headers) {
      HttpHeaders.Builder h = HttpHeaders.builder().add("Content-Type", "application/json");
      for (int i = 0; i < headers.length; i += 2) {
        h.add(headers[i], headers[i + 1]);
      }
      responses.add(HttpResponse.of(status, h.build(), body));
      return this;
    }

    @Override
    public HttpResponse send(HttpRequest request, HttpLimits limits) {
      sent.add(request);
      return responses.remove();
    }
  }

  private static DirectClient client(Queue queue, DpopKey key) {
    DirectClient.Builder builder =
        DirectClient.builder("app")
            .issuer(ISSUER)
            .endpoint("token_endpoint", ISSUER + "/token")
            .endpoint("revocation_endpoint", ISSUER + "/revoke")
            .clock(CLOCK)
            .transport(queue);
    return key == null ? builder.build() : builder.dpopKey(key).build();
  }

  @Test
  void bindsTokenRequestsAndRetriesOnceWithANonce() throws Exception {
    DpopKey key = DpopKey.generate();
    Queue queue =
        new Queue()
            .then(400, "{\"error\":\"use_dpop_nonce\"}", "DPoP-Nonce", "n-1")
            .then(200, "{\"access_token\":\"at\",\"token_type\":\"DPoP\"}");
    ClientToken token = client(queue, key).refresh(Secret.of("r"), null);
    assertEquals("DPoP", token.tokenType());
    assertEquals(2, queue.sent.size());
    List<String> first = queue.sent.get(0).headers().all("DPoP");
    List<String> second = queue.sent.get(1).headers().all("DPoP");
    assertEquals(1, first.size());
    assertEquals(1, second.size(), "the retry replaces the proof");
    assertNull(verify(key, first.get(0)).payload().get("nonce"));
    assertEquals("n-1", verify(key, second.get(0)).payload().get("nonce"));
    assertEquals("https://as.example/token", verify(key, second.get(0)).payload().get("htu"));

    Queue twice =
        new Queue()
            .then(400, "{\"error\":\"use_dpop_nonce\"}", "DPoP-Nonce", "n-1")
            .then(400, "{\"error\":\"use_dpop_nonce\"}", "DPoP-Nonce", "n-2");
    UpstreamOAuth2Exception refused =
        assertThrows(
            UpstreamOAuth2Exception.class, () -> client(twice, key).refresh(Secret.of("r"), null));
    assertEquals("use_dpop_nonce", refused.code().value());
    assertEquals(2, twice.sent.size(), "a nonce is retried once");

    Queue noNonce = new Queue().then(400, "{\"error\":\"use_dpop_nonce\"}");
    assertThrows(
        UpstreamOAuth2Exception.class, () -> client(noNonce, key).refresh(Secret.of("r"), null));
    assertEquals(1, noNonce.sent.size());
  }

  @Test
  void acceptsOnlyTheBoundTokenType() throws Exception {
    DpopKey key = DpopKey.generate();
    Queue bearer = new Queue().then(200, "{\"access_token\":\"at\",\"token_type\":\"Bearer\"}");
    assertEquals(
        ErrorCode.Standard.SERVER_ERROR,
        assertThrows(
                UpstreamOAuth2Exception.class,
                () -> client(bearer, key).refresh(Secret.of("r"), null))
            .code());
    Queue dpop = new Queue().then(200, "{\"access_token\":\"at\",\"token_type\":\"DPoP\"}");
    assertEquals(
        ErrorCode.Standard.SERVER_ERROR,
        assertThrows(
                UpstreamOAuth2Exception.class,
                () -> client(dpop, null).refresh(Secret.of("r"), null))
            .code());
    Queue revoke = new Queue().then(200, "");
    client(revoke, key).revoke(Secret.of("t"), null);
    assertTrue(revoke.sent.get(0).headers().all("DPoP").isEmpty(), "only token requests are bound");
  }
}
