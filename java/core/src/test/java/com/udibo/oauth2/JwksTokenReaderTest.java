package com.udibo.oauth2;

import static com.udibo.oauth2.Fixtures.privateKey;
import static com.udibo.oauth2.Fixtures.publicKey;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/** RFC 9068 access tokens checked against the issuer's key set. */
class JwksTokenReaderTest {
  record App(String id) implements Client {}

  record Member(String id) implements User {}

  private static final String ISSUER = "https://auth.example.com";
  private static final String AUDIENCE = "https://api.example.com";
  private static final long NOW = 1767225600L;

  /** Serves documents by URL and counts requests. */
  private static final class Server implements HttpTransport {
    final Map<String, String> documents = new LinkedHashMap<>();
    final List<String> requested = new ArrayList<>();
    boolean down;
    Runnable onSend = () -> {};

    @Override
    public HttpResponse send(HttpRequest request, HttpLimits limits) throws HttpTransportException {
      String url = request.uri().toString();
      requested.add(url);
      onSend.run();
      if (down) {
        throw new HttpTransportException(HttpTransportException.Kind.FAILED, "down");
      }
      String body = documents.get(url);
      return body == null
          ? HttpResponse.of(404, HttpHeaders.EMPTY, "")
          : HttpResponse.of(200, HttpHeaders.of("Content-Type", "application/json"), body);
    }

    long count(String url) {
      return requested.stream().filter(url::equals).count();
    }
  }

  private static String keySet(List<Map<String, Object>> keys) {
    return Json.write(Map.of("keys", keys));
  }

  private final MovingClock clock = new MovingClock(Instant.ofEpochSecond(NOW));
  private final Server server = new Server();

  private JwksTokenReader.Builder<App, Member> builder() {
    return JwksTokenReader.<App, Member>builder(ISSUER, AUDIENCE)
        .jwksUri(ISSUER + "/jwks")
        .clock(clock)
        .clockSkew(Duration.ZERO)
        .transport(server)
        .client(claims -> new App((String) claims.get("client_id")))
        .user(claims -> new Member((String) claims.get("sub")));
  }

  private static Map<String, Object> claims() {
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", ISSUER);
    claims.put("aud", AUDIENCE);
    claims.put("sub", "user-1");
    claims.put("client_id", "client-1");
    claims.put("iat", NOW - 60);
    claims.put("exp", NOW + 3600);
    claims.put("jti", "t1");
    claims.put("scope", "read write");
    return claims;
  }

  private static String sign(String key, Map<String, ?> header, Map<String, ?> claims) {
    return Jws.sign(header, claims, Jwk.importPrivate(privateKey(key)));
  }

  private static Map<String, Object> header(String kid) {
    Map<String, Object> header = new LinkedHashMap<>();
    header.put("alg", "ES256");
    header.put("typ", "at+jwt");
    header.put("kid", kid);
    return header;
  }

  private static String token(Map<String, ?> claims) {
    return sign("es256-a", header("es256-a"), claims);
  }

  /** conformance/vectors/jws.json verify cases, the access token reader ({@code accepted}). */
  @TestFactory
  Stream<DynamicTest> jwsAcceptedVectors() {
    Map<String, Object> vector = Fixtures.vector("jws.json");
    assertEquals(ISSUER, vector.get("issuer"));
    assertEquals(AUDIENCE, vector.get("audience"));
    assertEquals(NOW, ((Number) vector.get("now")).longValue());
    return Fixtures.cases("jws.json", "verify").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                (String) c.get("name"),
                () -> {
                  Server keys = new Server();
                  keys.documents.put(
                      ISSUER + "/jwks", keySet(List.of(publicKey((String) c.get("key")))));
                  JwksTokenReader<App, Member> reader = builder().transport(keys).build();
                  Token<App, Member> token = reader.getToken((String) c.get("token"));
                  assertEquals(c.get("accepted"), token != null);
                }));
  }

  @Test
  void acceptsAndProjectsAValidToken() throws Exception {
    server.documents.put(ISSUER + "/jwks", keySet(List.of(publicKey("es256-a"))));
    Map<String, Object> claims = claims();
    claims.put("exp", new java.math.BigDecimal(NOW + 3600 + ".25"));
    claims.put("cnf", Map.of("jkt", "thumb"));
    claims.put("act", Map.of("sub", "svc", "client_id", "agent"));
    String compact = token(claims);
    Token<App, Member> token = builder().build().getToken(compact);
    assertNotNull(token);
    assertEquals(compact, token.accessToken().expose());
    assertEquals("client-1", token.client().id());
    assertEquals("user-1", token.user().id());
    assertEquals(Scope.of("read", "write"), token.scope());
    assertEquals(Instant.ofEpochSecond(NOW + 3601), token.accessTokenExpiresAt());
    assertEquals("thumb", token.confirmation().jkt());
    assertEquals("agent", token.actor().clientId());
    assertEquals("t1", token.claims().get("jti"));
  }

  @Test
  void aClientsOwnTokenHasNoUser() throws Exception {
    server.documents.put(ISSUER + "/jwks", keySet(List.of(publicKey("es256-a"))));
    Map<String, Object> claims = claims();
    claims.put("sub", "client-1");
    JwksTokenReader<App, Member> reader =
        JwksTokenReader.<App, Member>builder(ISSUER, AUDIENCE)
            .jwksUri(ISSUER + "/jwks")
            .clock(clock)
            .transport(server)
            .client(c -> new App((String) c.get("client_id")))
            .build();
    assertNull(reader.getToken(token(claims)).user());
    assertNull(reader.getToken(token(claims())), "a user token needs a user projection");
  }

  @Test
  void refusesTokensOutsideTheProfile() throws Exception {
    server.documents.put(ISSUER + "/jwks", keySet(List.of(publicKey("es256-a"))));
    JwksTokenReader<App, Member> reader = builder().build();
    List<Map<String, Object>> bad = new ArrayList<>();
    for (String drop : List.of("sub", "client_id", "jti", "iat", "exp")) {
      Map<String, Object> c = claims();
      c.remove(drop);
      bad.add(c);
    }
    for (String idClaim : List.of("nonce", "at_hash", "c_hash", "s_hash")) {
      Map<String, Object> c = claims();
      c.put(idClaim, "x");
      bad.add(c);
    }
    Map<String, Object> list = claims();
    list.put("aud", List.of(AUDIENCE, ""));
    bad.add(list);
    Map<String, Object> scope = claims();
    scope.put("scope", 7);
    bad.add(scope);
    Map<String, Object> badScope = claims();
    badScope.put("scope", "a  b");
    bad.add(badScope);
    Map<String, Object> cnf = claims();
    cnf.put("cnf", Map.of("x5t#S256", "t"));
    bad.add(cnf);
    Map<String, Object> actor = claims();
    actor.put("act", Map.of("sub", "svc"));
    bad.add(actor);
    Map<String, Object> sub = claims();
    sub.put("sub", "");
    bad.add(sub);
    Map<String, Object> nbf = claims();
    nbf.put("nbf", NOW + 1);
    bad.add(nbf);
    Map<String, Object> iat = claims();
    iat.put("iat", "yesterday");
    bad.add(iat);
    for (Map<String, Object> c : bad) {
      assertNull(reader.getToken(token(c)), c.toString());
    }
    Map<String, Object> early = claims();
    early.put("nbf", NOW + 30);
    assertNotNull(builder().clockSkew(Duration.ofSeconds(30)).build().getToken(token(early)));
  }

  @Test
  void refusesUnacceptableHeaders() throws Exception {
    server.documents.put(ISSUER + "/jwks", keySet(List.of(publicKey("es256-a"))));
    JwksTokenReader<App, Member> reader = builder().build();
    List<Map<String, Object>> headers = new ArrayList<>();
    Map<String, Object> crit = header("es256-a");
    crit.put("crit", List.of("exp"));
    headers.add(crit);
    Map<String, Object> b64 = header("es256-a");
    b64.put("b64", false);
    headers.add(b64);
    Map<String, Object> emptyKid = header("");
    headers.add(emptyKid);
    Map<String, Object> numericTyp = header("es256-a");
    numericTyp.put("typ", 1);
    headers.add(numericTyp);
    Map<String, Object> noTyp = header("es256-a");
    noTyp.remove("typ");
    headers.add(noTyp);
    for (Map<String, Object> h : headers) {
      assertNull(reader.getToken(sign("es256-a", h, claims())), h.toString());
    }
    Map<String, Object> prefixed = header("es256-a");
    prefixed.put("typ", "Application/AT+JWT");
    assertNotNull(reader.getToken(sign("es256-a", prefixed, claims())));
    Map<String, Object> noKid = header("es256-a");
    noKid.remove("kid");
    assertNotNull(reader.getToken(sign("es256-a", noKid, claims())));
    assertNull(reader.getToken("a.b"));
    assertNull(reader.getToken("a.b.c.d"));
    assertNull(reader.getToken("!!.e30.sig"));
    assertNull(reader.getToken(token(claims()) + "\n"));
    assertNull(reader.getToken("x".repeat(65537)));
    assertNull(reader.getToken(Secret.PLACEHOLDER));
    Map<String, Object> jwtTyp = header("es256-a");
    jwtTyp.put("typ", "JWT");
    String idLike = sign("es256-a", jwtTyp, claims());
    assertNull(reader.getToken(idLike));
    assertNotNull(builder().types(List.of("at+jwt", "jwt")).build().getToken(idLike));
    assertNull(builder().algorithms(Set.of("RS256")).build().getToken(token(claims())));
  }

  @Test
  void skipsKeysThatCannotVerify() throws Exception {
    Map<String, Object> encryption = publicKey("es256-a");
    encryption.put("use", "enc");
    Map<String, Object> ops = publicKey("es256-a");
    ops.put("key_ops", List.of("encrypt"));
    Map<String, Object> wrongAlg = publicKey("es256-a");
    wrongAlg.put("alg", "RS256");
    Map<String, Object> broken = publicKey("es256-a");
    broken.put("x", "AAAA");
    server.documents.put(
        ISSUER + "/jwks",
        keySet(List.of(privateKey("es256-a"), encryption, ops, wrongAlg, broken)));
    JwksTokenReader<App, Member> reader = builder().build();
    assertNull(reader.getToken(token(claims())));
    Map<String, Object> verify = publicKey("es256-a");
    verify.put("key_ops", List.of("verify"));
    verify.put("use", "sig");
    server.documents.put(ISSUER + "/jwks", keySet(List.of(publicKey("rs256-a"), verify)));
    assertNotNull(builder().build().getToken(token(claims())));
  }

  @Test
  void discoversTheKeySetFromTheIssuer() throws Exception {
    String issuer = "https://auth.example.com/tenant";
    server.documents.put(
        "https://auth.example.com/.well-known/oauth-authorization-server/tenant",
        "{\"issuer\":\"https://other.example\",\"jwks_uri\":\"https://auth.example.com/k1\"}");
    server.documents.put(
        "https://auth.example.com/.well-known/openid-configuration/tenant",
        "{\"issuer\":\"" + issuer + "\",\"jwks_uri\":\"http://auth.example.com/k2\"}");
    server.documents.put(
        "https://auth.example.com/tenant/.well-known/openid-configuration",
        "{\"issuer\":\"" + issuer + "\",\"jwks_uri\":\"https://auth.example.com/k3\"}");
    server.documents.put("https://auth.example.com/k3", keySet(List.of(publicKey("es256-a"))));
    JwksTokenReader<App, Member> reader =
        JwksTokenReader.<App, Member>builder(issuer, AUDIENCE)
            .clock(clock)
            .transport(server)
            .client(c -> new App((String) c.get("client_id")))
            .user(c -> new Member((String) c.get("sub")))
            .build();
    Map<String, Object> claims = claims();
    claims.put("iss", issuer);
    assertNotNull(reader.getToken(token(claims)));
    assertEquals(0, server.count("https://auth.example.com/k1"));
    assertEquals(0, server.count("http://auth.example.com/k2"));
    assertTrue(reader.toString().contains(issuer));

    Server empty = new Server();
    JwksTokenReader<App, Member> nothing =
        JwksTokenReader.<App, Member>builder(ISSUER, AUDIENCE)
            .clock(clock)
            .transport(empty)
            .client(c -> new App("x"))
            .build();
    OAuth2Exception down =
        assertThrows(OAuth2Exception.class, () -> nothing.getToken(token(claims())));
    assertEquals(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, down.code());
    assertEquals(2, empty.requested.size(), "the path-less issuer's two OIDC forms are one URL");
  }

  @Test
  void cachesKeysAndRateLimitsRefetches() throws Exception {
    server.documents.put(ISSUER + "/jwks", keySet(List.of(publicKey("es256-a"))));
    JwksTokenReader<App, Member> reader = builder().build();
    String valid = token(claims());
    String rotated = sign("es256-b", header("es256-b"), claims());
    assertNotNull(reader.getToken(valid));
    assertNull(reader.getToken(rotated));
    assertNull(reader.getToken(rotated));
    assertEquals(1, server.count(ISSUER + "/jwks"), "an unknown kid waits for the fetch interval");

    clock.advance(Duration.ofSeconds(31));
    server.documents.put(
        ISSUER + "/jwks", keySet(List.of(publicKey("es256-a"), publicKey("es256-b"))));
    assertNotNull(reader.getToken(rotated));
    assertEquals(2, server.count(ISSUER + "/jwks"));

    clock.advance(JwksTokenReader.DEFAULT_CACHE_MAX_AGE);
    server.down = true;
    assertNotNull(reader.getToken(valid), "a failed refresh keeps the cached keys");
    assertEquals(3, server.count(ISSUER + "/jwks"));
    assertNotNull(reader.getToken(valid));
    assertEquals(3, server.count(ISSUER + "/jwks"));

    Server keys = new Server();
    keys.documents.put(ISSUER + "/jwks", "{\"keys\":[]}");
    OAuth2Exception empty =
        assertThrows(
            OAuth2Exception.class, () -> builder().transport(keys).build().getToken(valid));
    assertNotNull(empty.getCause());
    List<Map<String, Object>> many = new ArrayList<>();
    for (int i = 0; i <= JwksTokenReader.MAX_KEYS; i++) {
      many.add(publicKey("es256-a"));
    }
    keys.documents.put(ISSUER + "/jwks", keySet(many));
    assertThrows(OAuth2Exception.class, () -> builder().transport(keys).build().getToken(valid));
    keys.documents.put(ISSUER + "/jwks", "{\"keys\":[1,{\"kty\":\"EC\"}]}");
    assertNull(builder().transport(keys).build().getToken(valid));
  }

  /** Holds the key set request open until released. */
  private final class HeldRefresh {
    final CountDownLatch entered = new CountDownLatch(1);
    private final CountDownLatch release = new CountDownLatch(1);

    HeldRefresh() {
      server.onSend =
          () -> {
            entered.countDown();
            try {
              release.await();
            } catch (InterruptedException e) {
              Thread.currentThread().interrupt();
            }
          };
    }

    void release() {
      release.countDown();
    }
  }

  private static <T> FutureTask<T> start(Callable<T> call) {
    FutureTask<T> task = new FutureTask<>(call);
    Thread.ofVirtual().start(task);
    return task;
  }

  private static <T> T within(FutureTask<T> task) throws Exception {
    return task.get(5, TimeUnit.SECONDS);
  }

  @Test
  void servesCachedKeysWhileOneCallerRefreshesThem() throws Exception {
    server.documents.put(ISSUER + "/jwks", keySet(List.of(publicKey("es256-a"))));
    JwksTokenReader<App, Member> reader = builder().build();
    String valid = token(claims());
    assertNotNull(reader.getToken(valid));
    clock.advance(JwksTokenReader.DEFAULT_CACHE_MAX_AGE);
    server.documents.put(ISSUER + "/jwks", keySet(List.of(publicKey("es256-b"))));

    HeldRefresh held = new HeldRefresh();
    try {
      FutureTask<@Nullable Token<App, Member>> refresher = start(() -> reader.getToken(valid));
      assertTrue(held.entered.await(5, TimeUnit.SECONDS));
      for (int i = 0; i < 20; i++) {
        assertNotNull(within(start(() -> reader.getToken(valid))));
      }
      FutureTask<@Nullable Token<App, Member>> rotated =
          start(() -> reader.getToken(sign("es256-b", header("es256-b"), claims())));
      held.release();
      assertNull(within(refresher), "the refresher sees the keys it fetched");
      assertNotNull(within(rotated), "an unknown kid waits for the refresh in flight");
    } finally {
      held.release();
    }
    assertNull(reader.getToken(valid), "a withdrawn key stops verifying with the refresh");
    assertEquals(2, server.count(ISSUER + "/jwks"));
  }

  @Test
  void onlyTheTokenWithAnUnknownKidWaitsForItsRefetch() throws Exception {
    server.documents.put(ISSUER + "/jwks", keySet(List.of(publicKey("es256-a"))));
    JwksTokenReader<App, Member> reader = builder().build();
    String valid = token(claims());
    assertNotNull(reader.getToken(valid));
    clock.advance(Duration.ofSeconds(31));

    HeldRefresh held = new HeldRefresh();
    try {
      FutureTask<@Nullable Token<App, Member>> forged =
          start(() -> reader.getToken(sign("es256-b", header("es256-b"), claims())));
      assertTrue(held.entered.await(5, TimeUnit.SECONDS));
      assertNotNull(within(start(() -> reader.getToken(valid))));
      clock.advance(JwksTokenReader.DEFAULT_CACHE_MAX_AGE);
      assertNotNull(within(start(() -> reader.getToken(valid))), "also once the keys are stale");
      assertFalse(forged.isDone());
      held.release();
      assertNull(within(forged));
    } finally {
      held.release();
    }
    assertEquals(2, server.count(ISSUER + "/jwks"));
  }

  @Test
  void keysThatPassMaxStaleDuringAnothersRefreshAreNotServed() throws Exception {
    server.documents.put(ISSUER + "/jwks", keySet(List.of(publicKey("es256-a"))));
    JwksTokenReader<App, Member> reader = builder().build();
    Map<String, Object> late = claims();
    late.put("exp", NOW + 200_000);
    String valid = token(late);
    assertNotNull(reader.getToken(valid));
    clock.advance(JwksTokenReader.DEFAULT_MAX_STALE);
    server.down = true;

    HeldRefresh held = new HeldRefresh();
    try {
      FutureTask<@Nullable Token<App, Member>> refresher = start(() -> reader.getToken(valid));
      assertTrue(held.entered.await(5, TimeUnit.SECONDS));
      assertNotNull(within(start(() -> reader.getToken(valid))), "served up to the max stale age");
      clock.advance(Duration.ofSeconds(1));
      FutureTask<@Nullable Token<App, Member>> waiter = start(() -> reader.getToken(valid));
      held.release();
      for (FutureTask<@Nullable Token<App, Member>> refused : List.of(refresher, waiter)) {
        ExecutionException failed = assertThrows(ExecutionException.class, () -> within(refused));
        assertEquals(
            ErrorCode.Standard.TEMPORARILY_UNAVAILABLE,
            assertInstanceOf(OAuth2Exception.class, failed.getCause()).code());
      }
    } finally {
      held.release();
    }
    assertEquals(2, server.count(ISSUER + "/jwks"));
  }

  @Test
  void aColdStartSharesOneFetch() throws Exception {
    server.documents.put(ISSUER + "/jwks", keySet(List.of(publicKey("es256-a"))));
    JwksTokenReader<App, Member> reader = builder().build();
    String valid = token(claims());
    HeldRefresh held = new HeldRefresh();
    List<FutureTask<@Nullable Token<App, Member>>> callers = new ArrayList<>();
    try {
      for (int i = 0; i < 20; i++) {
        callers.add(start(() -> reader.getToken(valid)));
      }
      assertTrue(held.entered.await(5, TimeUnit.SECONDS));
    } finally {
      held.release();
    }
    for (FutureTask<@Nullable Token<App, Member>> caller : callers) {
      assertNotNull(within(caller));
    }
    assertEquals(1, server.count(ISSUER + "/jwks"));
  }

  @Test
  void anInterruptedCallerNeverStartsARefresh() throws Exception {
    server.documents.put(ISSUER + "/jwks", keySet(List.of(publicKey("es256-a"))));
    JwksTokenReader<App, Member> reader = builder().build();
    String valid = token(claims());
    assertNotNull(reader.getToken(valid));
    clock.advance(JwksTokenReader.DEFAULT_CACHE_MAX_AGE);

    Thread.currentThread().interrupt();
    assertThrows(InterruptedException.class, () -> reader.getToken(valid));
    assertFalse(Thread.interrupted());
    assertEquals(1, server.count(ISSUER + "/jwks"));
    assertNotNull(reader.getToken(valid));
    assertEquals(2, server.count(ISSUER + "/jwks"), "the next caller refreshes");
  }

  @Test
  void dropsCachedKeysOnceRefreshesHaveFailedForMaxStale() throws Exception {
    server.documents.put(ISSUER + "/jwks", keySet(List.of(publicKey("es256-a"))));
    JwksTokenReader<App, Member> reader = builder().build();
    Map<String, Object> late = claims();
    late.put("exp", NOW + 200_000);
    String valid = token(late);
    assertNotNull(reader.getToken(valid));
    server.down = true;

    clock.advance(JwksTokenReader.DEFAULT_MAX_STALE);
    assertNotNull(reader.getToken(valid), "served up to the max stale age");
    clock.advance(Duration.ofSeconds(1));
    OAuth2Exception dropped = assertThrows(OAuth2Exception.class, () -> reader.getToken(valid));
    assertEquals(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, dropped.code());

    server.down = false;
    clock.advance(Duration.ofSeconds(31));
    assertNotNull(reader.getToken(valid), "a successful fetch restores the keys");
  }

  @Test
  void refusesKeysThatPassMaxStaleDuringAFailedRefresh() throws Exception {
    server.documents.put(ISSUER + "/jwks", keySet(List.of(publicKey("es256-a"))));
    JwksTokenReader<App, Member> reader = builder().build();
    Map<String, Object> late = claims();
    late.put("exp", NOW + 200_000);
    String valid = token(late);
    assertNotNull(reader.getToken(valid));
    server.down = true;
    server.onSend = () -> clock.advance(Duration.ofSeconds(5));

    clock.advance(JwksTokenReader.DEFAULT_MAX_STALE.minusSeconds(1));
    OAuth2Exception dropped = assertThrows(OAuth2Exception.class, () -> reader.getToken(valid));
    assertEquals(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, dropped.code());
  }

  @Test
  void keepsServingCachedKeysWithAVeryLargeMaxStale() throws Exception {
    server.documents.put(ISSUER + "/jwks", keySet(List.of(publicKey("es256-a"))));
    JwksTokenReader<App, Member> reader =
        builder().maxStale(Duration.ofSeconds(Long.MAX_VALUE)).build();
    Map<String, Object> late = claims();
    late.put("exp", NOW + 3_000_000);
    String valid = token(late);
    assertNotNull(reader.getToken(valid));
    server.down = true;
    clock.advance(Duration.ofDays(30));
    assertNotNull(reader.getToken(valid));
  }

  @Test
  void refusesANegativeMaxStaleOrOneShorterThanTheFetchInterval() {
    assertThrows(
        IllegalArgumentException.class, () -> builder().maxStale(Duration.ofSeconds(-1)).build());
    assertThrows(
        IllegalArgumentException.class, () -> builder().maxStale(Duration.ofSeconds(29)).build());
    assertNotNull(builder().maxStale(Duration.ofSeconds(30)).build());
  }

  @Test
  void projectionsDecideTheModels() throws Exception {
    server.documents.put(ISSUER + "/jwks", keySet(List.of(publicKey("es256-a"))));
    String valid = token(claims());
    assertNull(builder().client(c -> new App("someone-else")).build().getToken(valid));
    assertNull(builder().client(c -> null).build().getToken(valid));
    assertNull(builder().user(c -> new Member("u2")).build().getToken(valid));
    IllegalStateException failure = new IllegalStateException("db down");
    assertSame(
        failure,
        assertThrows(
            IllegalStateException.class,
            () ->
                builder()
                    .client(c -> {
                      throw failure;
                    })
                    .build()
                    .getToken(valid)));
    assertNull(
        JwksTokenReader.<App, Member>builder(ISSUER, "https://other.example")
            .jwksUri(ISSUER + "/jwks")
            .clock(clock)
            .transport(server)
            .client(c -> new App((String) c.get("client_id")))
            .build()
            .getToken(valid));
    assertNotNull(
        JwksTokenReader.<App, Member>builder(ISSUER, "https://other.example")
            .audience(AUDIENCE)
            .jwksUri(ISSUER + "/jwks")
            .clock(clock)
            .transport(server)
            .client(c -> new App((String) c.get("client_id")))
            .user(c -> new Member((String) c.get("sub")))
            .build()
            .getToken(valid));
    Map<String, Object> okta = claims();
    okta.remove("client_id");
    okta.put("cid", "client-1");
    okta.remove("jti");
    okta.put("uti", "t1");
    assertNotNull(
        builder()
            .clientIdClaim("cid")
            .tokenIdClaim("uti")
            .client(c -> new App((String) c.get("cid")))
            .build()
            .getToken(token(okta)));
  }

  @Test
  void theBuilderRefusesUnsafeSettings() {
    assertThrows(
        IllegalArgumentException.class,
        () ->
            JwksTokenReader.<App, Member>builder("http://auth.example.com", AUDIENCE)
                .client(c -> null)
                .build());
    assertThrows(
        IllegalArgumentException.class,
        () ->
            JwksTokenReader.<App, Member>builder(ISSUER + "?x=1", AUDIENCE)
                .client(c -> null)
                .build());
    assertThrows(
        IllegalArgumentException.class, () -> JwksTokenReader.<App, Member>builder(ISSUER, ""));
    assertThrows(
        IllegalArgumentException.class,
        () -> JwksTokenReader.<App, Member>builder(ISSUER, AUDIENCE).build());
    assertThrows(
        IllegalArgumentException.class,
        () -> builder().jwksUri("http://auth.example.com/jwks").build());
    assertThrows(
        IllegalArgumentException.class, () -> builder().algorithms(Set.of("HS256")).build());
    assertThrows(IllegalArgumentException.class, () -> builder().algorithms(Set.of()).build());
    assertThrows(IllegalArgumentException.class, () -> builder().types(List.of(" ")).build());
    assertThrows(IllegalArgumentException.class, () -> builder().clientIdClaim("").build());
    assertThrows(
        IllegalArgumentException.class, () -> builder().clockSkew(Duration.ofSeconds(-1)).build());
    assertThrows(
        IllegalArgumentException.class, () -> builder().fetchTimeout(Duration.ZERO).build());
    assertThrows(IllegalArgumentException.class, () -> builder().maxResponseBytes(0).build());
    assertNotNull(
        JwksTokenReader.<App, Member>builder("http://127.0.0.1:8080", AUDIENCE)
            .allowLoopbackHttp(true)
            .allowPrivateNetwork(true)
            .cacheMaxAge(Duration.ZERO)
            .minFetchInterval(Duration.ZERO)
            .client(c -> null)
            .build());
    assertNotNull(JwksTokenReader.<App, Member>builder(ISSUER, AUDIENCE).client(c -> null).build());
  }

  @Test
  void modelsCheckTheirMembers() {
    assertThrows(IllegalArgumentException.class, () -> new ActorClaim("", "c", null));
    ActorClaim chain = new ActorClaim("s", "c", null);
    for (int i = 1; i < ActorClaim.MAX_DEPTH; i++) {
      chain = new ActorClaim("s", "c", chain);
    }
    ActorClaim deepest = chain;
    assertThrows(IllegalArgumentException.class, () -> new ActorClaim("s", "c", deepest));
    assertThrows(IllegalArgumentException.class, () -> new TokenConfirmation(""));
    List<String> amr = new ArrayList<>(List.of("pwd"));
    AuthenticationContext context = new AuthenticationContext(null, "1", amr);
    amr.add("otp");
    assertEquals(List.of("pwd"), context.amr());
    Token<App, Member> token =
        Token.<App, Member>builder(Secret.of("at"), new App("c"))
            .code(Secret.of("code"))
            .codeVerifierHash("h")
            .nonce("n")
            .resource("https://api.example")
            .authenticationContext(context)
            .exchangedFrom("parent")
            .build();
    Token<App, Member> copy =
        token.toBuilder().accessToken(Secret.of("at2")).client(new App("d")).build();
    assertEquals("n", copy.nonce());
    assertEquals("d", copy.client().id());
    assertEquals("h", copy.codeVerifierHash());
    assertTrue(token.toString().contains(Secret.PLACEHOLDER));
    @Nullable Object none = null;
    assertNull(Claims.numericDate(none));
    assertNull(Claims.numericDate(new java.math.BigDecimal("8640000000001")));
    assertEquals(
        Instant.ofEpochSecond(1, 500_000_000), Claims.numericDate(new java.math.BigDecimal("1.5")));
    assertEquals(Instant.ofEpochSecond(5), Claims.numericDate(java.math.BigInteger.valueOf(5)));
  }
}
