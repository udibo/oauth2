package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

/** Authenticating requests to a protected resource. */
class ResourceServerTest {
  record App(String id) implements Client {}

  record Member(String id) implements User {}

  private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
  private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
  private static final String API = "https://api.example";

  private final Map<String, Token<App, Member>> tokens = new HashMap<>();
  private final TokenReader<App, Member> reader = tokens::get;
  private final DpopKey key = DpopKey.generate();

  private Token.Builder<App, Member> token(String access) {
    return Token.<App, Member>builder(Secret.of(access), new App("app"))
        .user(new Member("u1"))
        .scope(Scope.of("read", "write"))
        .accessTokenExpiresAt(NOW.plusSeconds(60));
  }

  private ResourceServer.Builder<App, Member> builder() {
    return ResourceServer.builder(reader).clock(CLOCK);
  }

  private static HttpRequest get(String... headers) {
    return request("GET", API + "/things?id=1", "", headers);
  }

  private static HttpRequest request(String method, String url, String body, String... headers) {
    HttpRequest.Builder b = HttpRequest.builder(method, URI.create(url));
    for (int i = 0; i < headers.length; i += 2) {
      b.header(headers[i], headers[i + 1]);
    }
    if (!body.isEmpty()) {
      b.body(body);
    }
    return b.build();
  }

  private static OAuth2Exception refused(
      ResourceServer<App, Member> server, HttpRequest request, ErrorCode.Standard code) {
    OAuth2Exception e = assertThrows(OAuth2Exception.class, () -> server.authenticate(request));
    assertEquals(code, e.code());
    return e;
  }

  private static @Nullable String challenge(OAuth2Exception e) {
    return e.headers().firstValue("WWW-Authenticate").orElse(null);
  }

  @Test
  void acceptsABearerTokenAndRefusesWhatIsMissingOrMalformed() throws Exception {
    tokens.put("t1", token("t1").build());
    ResourceServer<App, Member> server = builder().requiredScope(Scope.of("read")).build();
    assertEquals("app", server.authenticate(get("Authorization", "bearer   t1 ")).client().id());

    OAuth2Exception none = refused(server, get(), ErrorCode.Standard.ACCESS_DENIED);
    assertEquals("Bearer realm=\"Service\"", challenge(none));
    assertEquals(challenge(none), challenge(server.unauthenticated()));
    assertEquals(ErrorCode.Standard.ACCESS_DENIED, server.unauthenticated().code());
    assertEquals(401, none.code().status());
    assertNull(
        challenge(
            refused(
                server,
                get("Authorization", "Bearer t1", "Authorization", "Bearer t1"),
                ErrorCode.Standard.INVALID_REQUEST)));
    refused(
        server,
        request("GET", API + "/x?access_token=t1", "", "Authorization", "Bearer t1"),
        ErrorCode.Standard.INVALID_REQUEST);
    OAuth2Exception unknown =
        refused(server, get("Authorization", "Bearer nope"), ErrorCode.Standard.INVALID_TOKEN);
    assertTrue(
        challenge(unknown)
            .startsWith("Bearer realm=\"Service\", error=\"invalid_token\", error_description=\""));
    refused(
        server,
        get("Authorization", "Bearer " + Secret.PLACEHOLDER),
        ErrorCode.Standard.ACCESS_DENIED);
    refused(server, get("Authorization", "Basic dTpw"), ErrorCode.Standard.ACCESS_DENIED);
    refused(server, get("Authorization", "DPoP t1"), ErrorCode.Standard.ACCESS_DENIED);
  }

  @Test
  void checksExpiryScopeAndSubject() throws Exception {
    tokens.put("old", token("old").accessTokenExpiresAt(NOW).build());
    tokens.put("narrow", token("narrow").scope(Scope.of("read")).build());
    tokens.put("none", token("none").scope(null).build());
    tokens.put("clash", token("clash").user(new Member("app")).build());
    ResourceServer<App, Member> server = builder().requiredScope(Scope.of("read", "write")).build();
    refused(server, get("Authorization", "Bearer old"), ErrorCode.Standard.INVALID_TOKEN);
    assertEquals(
        "old",
        builder()
            .clockSkew(Duration.ofSeconds(1))
            .build()
            .authenticate(get("Authorization", "Bearer old"))
            .accessToken()
            .expose());
    OAuth2Exception narrow =
        refused(
            server, get("Authorization", "Bearer narrow"), ErrorCode.Standard.INSUFFICIENT_SCOPE);
    assertEquals(403, narrow.code().status());
    assertTrue(challenge(narrow).endsWith(", scope=\"read write\""), challenge(narrow));
    refused(server, get("Authorization", "Bearer none"), ErrorCode.Standard.INSUFFICIENT_SCOPE);
    refused(server, get("Authorization", "Bearer clash"), ErrorCode.Standard.INVALID_TOKEN);
    assertEquals(
        "narrow",
        server
            .authenticate(get("Authorization", "Bearer narrow"), Scope.of("read"))
            .accessToken()
            .expose());
    ResourceServer<App, Member> hierarchy =
        builder()
            .requiredScope(Scope.of("read:things"))
            .scopeSatisfies((granted, required) -> granted.contains("read"))
            .build();
    hierarchy.authenticate(get("Authorization", "Bearer narrow"));
    assertFalse(hierarchy.hasScope(tokens.get("none"), Scope.of("read")));
    assertTrue(hierarchy.hasScope(tokens.get("none"), Scope.EMPTY));
  }

  @Test
  void readsAFormBodyToken() throws Exception {
    tokens.put("t1", token("t1").build());
    ResourceServer<App, Member> server = builder().maxTokenBodyBytes(64).build();
    String form = "application/x-www-form-urlencoded; charset=UTF-8";
    assertEquals(
        "t1",
        server
            .authenticate(request("POST", API + "/x", "a=1&access_token=t1", "Content-Type", form))
            .accessToken()
            .expose());
    assertEquals(
        "t1",
        server.accessToken(request("POST", API + "/x", "access_token=t1", "Content-Type", form)));
    refused(
        server,
        request("POST", API + "/x", "access_token=t1&access_token=t1", "Content-Type", form),
        ErrorCode.Standard.ACCESS_DENIED);
    refused(
        server,
        request("POST", API + "/x", "access_token=t1", "Content-Type", "application/json"),
        ErrorCode.Standard.ACCESS_DENIED);
    refused(
        server,
        request("POST", API + "/x", "access_token=t1", "Content-Type", form, "Content-Type", form),
        ErrorCode.Standard.ACCESS_DENIED);
    refused(
        server,
        request("POST", API + "/x", "access_token=t1&pad=" + "x".repeat(64), "Content-Type", form),
        ErrorCode.Standard.ACCESS_DENIED);
    refused(
        server,
        request("PUT", API + "/x", "access_token=t1", "Content-Type", form),
        ErrorCode.Standard.ACCESS_DENIED);
    refused(
        server,
        request("POST", API + "/x", "", "Content-Type", form),
        ErrorCode.Standard.ACCESS_DENIED);
    assertEquals(64, server.maxTokenBodyBytes());
    assertNull(server.accessToken(get()));
    assertNull(server.accessToken(get("Authorization", "Bearer a", "Authorization", "Bearer b")));
    assertEquals("a", server.accessToken(get("Authorization", "Bearer a")));
  }

  private ResourceServer<App, Member> dpopServer(DpopVerifier.NoncePolicy nonce) {
    DpopVerifier.Builder verifier =
        DpopVerifier.builder()
            .clock(CLOCK)
            .replayStore(MemoryDpopReplayStore.builder().clock(CLOCK).build());
    if (nonce != null) {
      verifier.noncePolicy(nonce);
    }
    return builder().origin(API + "/").dpop(verifier.build()).build();
  }

  private String proof(String access, @Nullable String nonce) {
    return key.proof("GET", API + "/things", Secret.of(access), nonce, CLOCK);
  }

  @Test
  void acceptsDpopBoundTokensWithAProof() throws Exception {
    tokens.put("b1", token("b1").confirmation(new TokenConfirmation(key.thumbprint())).build());
    tokens.put("t1", token("t1").build());
    ResourceServer<App, Member> server = dpopServer(n -> null);
    assertEquals(
        "b1",
        server
            .authenticate(get("Authorization", "DPoP b1", "DPoP", proof("b1", null)))
            .accessToken()
            .expose());
    assertEquals("b1", server.accessToken(get("Authorization", "DPoP b1")));
    refused(server, get("Authorization", "Bearer b1"), ErrorCode.Standard.INVALID_TOKEN);
    refused(
        server,
        get("Authorization", "DPoP t1", "DPoP", proof("t1", null)),
        ErrorCode.Standard.INVALID_TOKEN);
    refused(server, get("Authorization", "DPoP b1"), ErrorCode.Standard.INVALID_TOKEN);
    refused(
        server,
        get("Authorization", "DPoP b1", "DPoP", proof("b1", null), "DPoP", proof("b1", null)),
        ErrorCode.Standard.INVALID_TOKEN);
    OAuth2Exception wrongKey =
        refused(
            server,
            get(
                "Authorization",
                "DPoP b1",
                "DPoP",
                DpopKey.generate().proof("GET", API + "/things", Secret.of("b1"), null, CLOCK)),
            ErrorCode.Standard.INVALID_TOKEN);
    assertTrue(
        challenge(wrongKey)
            .contains(", DPoP realm=\"Service\", algs=\"ES256\", error=\"invalid_token\""),
        challenge(wrongKey));
    OAuth2Exception none = refused(server, get(), ErrorCode.Standard.ACCESS_DENIED);
    assertEquals(
        "Bearer realm=\"Service\", DPoP realm=\"Service\", algs=\"ES256\"", challenge(none));
    assertEquals(
        "t1", server.authenticate(get("Authorization", "Bearer t1")).accessToken().expose());
  }

  @Test
  void aBoundTokenIsRefusedWithoutDpop() {
    tokens.put("b1", token("b1").confirmation(new TokenConfirmation(key.thumbprint())).build());
    refused(builder().build(), get("Authorization", "Bearer b1"), ErrorCode.Standard.INVALID_TOKEN);
  }

  @Test
  void acceptBoundTokensAsBearerOptsOutOnlyWithoutDpop() throws Exception {
    tokens.put("b1", token("b1").confirmation(new TokenConfirmation(key.thumbprint())).build());
    assertEquals(
        "b1",
        builder()
            .acceptBoundTokensAsBearer(true)
            .build()
            .authenticate(get("Authorization", "Bearer b1"))
            .accessToken()
            .expose());
    ResourceServer<App, Member> withDpop =
        builder()
            .origin(API + "/")
            .dpop(DpopVerifier.builder().clock(CLOCK).replayStore((k, e) -> true).build())
            .acceptBoundTokensAsBearer(true)
            .build();
    refused(withDpop, get("Authorization", "Bearer b1"), ErrorCode.Standard.INVALID_TOKEN);
  }

  @Test
  void passesOnANonceChallenge() throws Exception {
    tokens.put("b1", token("b1").confirmation(new TokenConfirmation(key.thumbprint())).build());
    ResourceServer<App, Member> server = dpopServer(n -> "n1".equals(n) ? null : "n1");
    OAuth2Exception challenge =
        refused(
            server,
            get("Authorization", "DPoP b1", "DPoP", proof("b1", null)),
            ErrorCode.Standard.USE_DPOP_NONCE);
    assertEquals("n1", challenge.headers().firstValue("DPoP-Nonce").orElseThrow());
    assertEquals(
        "DPoP realm=\"Service\", algs=\"ES256\", error=\"use_dpop_nonce\"", challenge(challenge));
    server.authenticate(get("Authorization", "DPoP b1", "DPoP", proof("b1", "n1")));
    IllegalStateException failure = new IllegalStateException("nonce store down");
    ResourceServer<App, Member> broken =
        dpopServer(n -> {
          throw failure;
        });
    assertSame(
        failure,
        assertThrows(
            IllegalStateException.class,
            () -> broken.authenticate(get("Authorization", "DPoP b1", "DPoP", proof("b1", null)))));
  }

  @Test
  void aUrlResolverNamesTheProofTarget() throws Exception {
    tokens.put("b1", token("b1").confirmation(new TokenConfirmation(key.thumbprint())).build());
    AtomicReference<String> target = new AtomicReference<>("https://public.example/things");
    ResourceServer<App, Member> server =
        builder()
            .dpop(DpopVerifier.builder().clock(CLOCK).replayStore((k, e) -> true).build())
            .dpopUrl(r -> target.get())
            .build();
    String proof = key.proof("GET", "https://public.example/things", Secret.of("b1"), null, CLOCK);
    server.authenticate(get("Authorization", "DPoP b1", "DPoP", proof));
    target.set("");
    assertThrows(
        IllegalStateException.class,
        () -> server.authenticate(get("Authorization", "DPoP b1", "DPoP", proof)));
  }

  @Test
  void readerFailuresPropagate() {
    IllegalStateException failure = new IllegalStateException("db down");
    ResourceServer<App, Member> server =
        ResourceServer.<App, Member>builder(
                access -> {
                  throw failure;
                })
            .build();
    assertSame(
        failure,
        assertThrows(
            IllegalStateException.class,
            () -> server.authenticate(get("Authorization", "Bearer x"))));
    assertTrue(server.toString().startsWith("ResourceServer["));
  }

  @Test
  void challengesAreSanitized() {
    ResourceServer<App, Member> server = builder().realm("My \"API\"").build();
    assertEquals(
        "Bearer realm=\"My \\\"API\\\"\", error=\"invalid_token\", error_description=\"a 'b' ?c?\"",
        server.challenge(ErrorCode.Standard.INVALID_TOKEN, "a \"b\" \\c\u00e9\n", "bad\"scope"));
    assertEquals(
        "Bearer realm=\"My \\\"API\\\"\", error=\"invalid_token\", scope=\"a b\"",
        server.challenge(ErrorCode.Standard.INVALID_TOKEN, "", "a b"));
  }

  @Test
  void theBuilderRefusesBadSettings() {
    assertThrows(IllegalArgumentException.class, () -> builder().realm("caf\u00e9").build());
    assertThrows(
        IllegalArgumentException.class, () -> builder().clockSkew(Duration.ofSeconds(-1)).build());
    assertThrows(IllegalArgumentException.class, () -> builder().maxTokenBodyBytes(0).build());
    DpopVerifier verifier = DpopVerifier.builder().replayStore((k, e) -> true).build();
    assertThrows(IllegalArgumentException.class, () -> builder().dpop(verifier).build());
    for (String origin :
        List.of(
            "ftp://api.example",
            "https://api.example/path",
            "https://u@api.example",
            "https://api.example?",
            "https://api.example#",
            "https://api.example?x",
            "not a url",
            "https:///x")) {
      assertThrows(IllegalArgumentException.class, () -> builder().origin(origin).build(), origin);
    }
    builder().origin("http://localhost:8080").build();
  }

  @Test
  void theCombinedReaderRoutesByType() throws Exception {
    Token<App, Member> fromJwt = token("jwt").build();
    Token<App, Member> fromIntrospection = token("opaque").build();
    CombinedTokenReader<App, Member> combined =
        new CombinedTokenReader<>(a -> fromJwt, a -> fromIntrospection);
    String header =
        com.udibo.oauth2.crypto.Crypto.base64urlEncode(
            "{\"typ\":\"application/AT+JWT\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
    String jwtHeader =
        com.udibo.oauth2.crypto.Crypto.base64urlEncode(
            "{\"typ\":\"JWT\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
    assertSame(fromJwt, combined.getToken(header + ".e30.sig"));
    assertSame(fromIntrospection, combined.getToken(jwtHeader + ".e30.sig"));
    assertSame(fromIntrospection, combined.getToken("opaque"));
    assertSame(fromIntrospection, combined.getToken("!!.e30.sig"));
    assertSame(
        fromJwt,
        new CombinedTokenReader<>(a -> fromJwt, a -> fromIntrospection, List.of("jwt"))
            .getToken(jwtHeader + ".e30.sig"));
    assertThrows(
        IllegalArgumentException.class,
        () -> new CombinedTokenReader<App, Member>(a -> null, a -> null, List.of()));
    assertTrue(combined.toString().startsWith("CombinedTokenReader["));
  }

  @Test
  void headersArePreserved() {
    assertEquals(HttpHeaders.EMPTY.all("x"), List.of());
  }
}
