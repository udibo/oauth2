package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.internal.Challenges;
import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ResourceRequestTest {
  private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
  private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
  private static final String ISSUER = "https://as.example";
  private static final String API = "https://api.example";

  private static final class Queue implements HttpTransport {
    final Deque<HttpResponse> responses = new ArrayDeque<>();
    final List<HttpRequest> sent = new ArrayList<>();

    Queue then(int status, String body, String... headers) {
      HttpHeaders.Builder h = HttpHeaders.builder();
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
    DirectClient.Builder b =
        DirectClient.builder("app")
            .issuer(ISSUER)
            .endpoint("token_endpoint", ISSUER + "/token")
            .clock(CLOCK)
            .transport(queue);
    return key == null ? b.build() : b.dpopKey(key).build();
  }

  private static ClientToken bearer(String access, String refresh) {
    return new ClientToken(
        Secret.of(access),
        "Bearer",
        refresh == null ? null : Secret.of(refresh),
        null,
        null,
        NOW.plusSeconds(60));
  }

  private static HttpRequest get(String url) {
    return HttpRequest.builder("GET", URI.create(url)).header("DPoP", "stale").build();
  }

  @Test
  void addsABearerTokenForTheResourceOrigin() {
    DirectClient client = client(new Queue(), null);
    HttpRequest out = client.authorizeResourceRequest(get(API + "/x?y=1"), API, bearer("at", null));
    assertEquals(List.of("Bearer at"), out.headers().all("Authorization"));
    assertTrue(out.headers().all("DPoP").isEmpty(), "a stale proof is removed");
    for (String url :
        new String[] {
          "https://evil.example/x", "http://api.example/x", "https://api.example:8443/x"
        }) {
      assertThrows(
          IllegalArgumentException.class,
          () -> client.authorizeResourceRequest(get(url), API, bearer("at", null)),
          url);
    }
    for (String origin : new String[] {API + "/path", API + "?q", "http://api.example"}) {
      assertThrows(
          IllegalArgumentException.class,
          () -> client.authorizeResourceRequest(get(API + "/x"), origin, bearer("at", null)),
          origin);
    }
    ClientToken expired = new ClientToken(Secret.of("at"), "Bearer", null, null, null, NOW);
    assertThrows(
        IllegalArgumentException.class,
        () -> client.authorizeResourceRequest(get(API), API, expired));
    ClientToken dpop = new ClientToken(Secret.of("at"), "DPoP", null, null, null, null);
    assertThrows(
        IllegalArgumentException.class, () -> client.authorizeResourceRequest(get(API), API, dpop));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            client(new Queue(), DpopKey.generate())
                .authorizeResourceRequest(get(API), API, bearer("at", null)));
  }

  @Test
  void signsDpopRequestsAndRetriesOnceWithANonce() throws Exception {
    DpopKey key = DpopKey.generate();
    Queue queue =
        new Queue()
            .then(
                401,
                "",
                "WWW-Authenticate",
                "DPoP error=\"use_dpop_nonce\", algs=\"ES256\"",
                "DPoP-Nonce",
                "n-1")
            .then(200, "ok");
    ClientToken token = new ClientToken(Secret.of("at"), "DPoP", null, null, null, null);
    HttpResponse response = client(queue, key).sendResource(get(API + "/x?y=1"), API, token);
    assertEquals(200, response.status());
    assertEquals(2, queue.sent.size());
    HttpRequest retry = queue.sent.get(1);
    assertEquals(List.of("DPoP at"), retry.headers().all("Authorization"));
    Map<String, Object> claims =
        Jws.verify(
                retry.headers().all("DPoP").get(0),
                Jwk.importPublic(key.publicJwk()),
                NOW,
                Duration.ZERO)
            .orElseThrow()
            .payload();
    assertEquals("n-1", claims.get("nonce"));
    assertEquals("https://api.example/x", claims.get("htu"));
    assertEquals("GET", claims.get("htm"));
    assertEquals(DpopKey.accessTokenHash(Secret.of("at")), claims.get("ath"));

    Queue twice =
        new Queue()
            .then(401, "", "WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"", "DPoP-Nonce", "n-1")
            .then(
                401, "", "WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"", "DPoP-Nonce", "n-2");
    assertEquals(401, client(twice, key).sendResource(get(API), API, token).status());
    assertEquals(2, twice.sent.size());
    Queue quotedComma =
        new Queue()
            .then(
                401,
                "",
                "WWW-Authenticate",
                "DPoP error_description=\"x, error=use_dpop_nonce\"",
                "DPoP-Nonce",
                "n");
    assertEquals(401, client(quotedComma, key).sendResource(get(API), API, token).status());
    assertEquals(1, quotedComma.sent.size(), "a quoted string is not a parameter");
  }

  @Test
  void refreshesOnceOnInvalidToken() throws Exception {
    Queue queue =
        new Queue()
            .then(401, "", "WWW-Authenticate", "Bearer realm=\"api\", error=\"invalid_token\"")
            .then(200, "{\"access_token\":\"at2\",\"token_type\":\"Bearer\"}")
            .then(200, "ok");
    ResourceResponse result =
        client(queue, null).sendResourceWithRefresh(get(API + "/x"), API, bearer("at1", "r1"));
    assertEquals(200, result.response().status());
    assertEquals("at2", result.token().accessToken().expose());
    assertEquals("r1", result.token().refreshToken().expose());
    assertEquals(List.of("Bearer at2"), queue.sent.get(2).headers().all("Authorization"));

    ClientToken noRefresh = bearer("at1", null);
    Queue plain = new Queue().then(401, "", "WWW-Authenticate", "Bearer error=\"invalid_token\"");
    ResourceResponse kept = client(plain, null).sendResourceWithRefresh(get(API), API, noRefresh);
    assertSame(noRefresh, kept.token());
    Queue otherError =
        new Queue()
            .then(401, "", "WWW-Authenticate", "Basic error=\"invalid_token\", Bearer realm=\"x\"");
    ClientToken withRefresh = bearer("at1", "r1");
    assertSame(
        withRefresh,
        client(otherError, null).sendResourceWithRefresh(get(API), API, withRefresh).token());
    assertEquals(1, otherError.sent.size(), "another scheme's error does not trigger a refresh");
    Queue forbidden = new Queue().then(403, "");
    assertSame(
        withRefresh,
        client(forbidden, null).sendResourceWithRefresh(get(API), API, withRefresh).token());
  }

  @Test
  void parsesChallenges() {
    assertTrue(
        Challenges.reportsError(List.of("Bearer error=invalid_token"), "Bearer", "invalid_token"));
    assertTrue(
        Challenges.reportsError(
            List.of("Basic realm=\"a\", bearer error=\"invalid_token\""),
            "Bearer",
            "invalid_token"));
    assertFalse(
        Challenges.reportsError(
            List.of("Bearer error=\"invalid_token"), "Bearer", "invalid_token"));
    assertFalse(
        Challenges.reportsError(
            List.of("Bearer realm=\"a\\\"b\", Basic error=invalid_token"),
            "Bearer",
            "invalid_token"));
    assertFalse(
        Challenges.reportsError(List.of("Bearer, error=invalid_token"), "Bearer", "invalid_token"));
    assertFalse(Challenges.reportsError(List.of(""), "Bearer", "invalid_token"));
  }
}
