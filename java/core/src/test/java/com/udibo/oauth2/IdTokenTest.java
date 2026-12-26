package com.udibo.oauth2;

import static com.udibo.oauth2.Fixtures.privateKey;
import static com.udibo.oauth2.Fixtures.publicKey;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Verifying ID tokens and checking the authentication age a max_age asked for. */
class IdTokenTest {
  private static final String ISSUER = "https://as.example";
  private static final String REDIRECT = "https://app.example/callback";
  private static final long NOW = 1767225600L;
  private static final Clock CLOCK = Clock.fixed(Instant.ofEpochSecond(NOW), ZoneOffset.UTC);
  private static final Secret BINDING = Secret.of("browser-binding-1");
  private static final String LOGOUT = "http://schemas.openid.net/event/backchannel-logout";

  /** Serves documents by URL and records requests; the token endpoint answers {@code issued}. */
  private static final class Server implements HttpTransport {
    final Map<String, String> documents = new LinkedHashMap<>();
    final List<String> requested = new ArrayList<>();
    String issued = "";
    boolean down;

    @Override
    public HttpResponse send(HttpRequest request, HttpLimits limits) throws HttpTransportException {
      String url = request.uri().toString();
      requested.add(url);
      if (down && url.endsWith("/jwks")) {
        throw new HttpTransportException(HttpTransportException.Kind.FAILED, "down");
      }
      String body =
          url.equals(ISSUER + "/token")
              ? "{\"access_token\":\"at-1\",\"token_type\":\"Bearer\",\"expires_in\":60,"
                  + "\"id_token\":\""
                  + issued
                  + "\"}"
              : documents.get(url);
      return body == null
          ? HttpResponse.of(404, HttpHeaders.EMPTY, "")
          : HttpResponse.of(200, HttpHeaders.of("Content-Type", "application/json"), body);
    }
  }

  private final Server server = new Server();

  IdTokenTest() {
    server.documents.put(
        ISSUER + "/.well-known/oauth-authorization-server",
        "{\"issuer\":\""
            + ISSUER
            + "\",\"token_endpoint\":\""
            + ISSUER
            + "/token\","
            + "\"authorization_endpoint\":\""
            + ISSUER
            + "/authorize\","
            + "\"userinfo_endpoint\":\"https://as.example/userinfo\","
            + "\"jwks_uri\":\""
            + ISSUER
            + "/jwks\"}");
    server.documents.put(
        ISSUER + "/jwks",
        Json.write(Map.of("keys", List.of(publicKey("es256-a"), publicKey("rs256-a")))));
  }

  private DirectClient client() {
    return DirectClient.builder("app").issuer(ISSUER).clock(CLOCK).transport(server).build();
  }

  private static Map<String, Object> claims() {
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", ISSUER);
    claims.put("aud", "app");
    claims.put("sub", "user-1");
    claims.put("iat", NOW - 10);
    claims.put("exp", NOW + 300);
    return claims;
  }

  private static String sign(String key, String alg, Map<String, ?> claims) {
    Map<String, Object> header = new LinkedHashMap<>();
    header.put("alg", alg);
    header.put("kid", key);
    return Jws.sign(header, claims, Jwk.importPrivate(privateKey(key)));
  }

  private static String sign(Map<String, ?> claims) {
    return sign("es256-a", "ES256", claims);
  }

  private static ClientToken token(String idToken) {
    return new ClientToken(
        Secret.of("at-1"), "Bearer", null, Secret.of(idToken), null, Instant.ofEpochSecond(NOW));
  }

  private static String atHash(String accessToken) throws Exception {
    byte[] digest =
        MessageDigest.getInstance("SHA-256").digest(accessToken.getBytes(StandardCharsets.UTF_8));
    return Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOf(digest, 16));
  }

  private static Map<String, Object> with(Consumer<Map<String, Object>> change) {
    Map<String, Object> claims = claims();
    change.accept(claims);
    return claims;
  }

  private InvalidIdTokenException refused(ClientToken token, String nonce) {
    return assertThrows(InvalidIdTokenException.class, () -> client().verifyIdToken(token, nonce));
  }

  @Test
  void diagnosesIssuerAndClockWithoutClaimValues() throws Exception {
    var wrong = refused(token(sign(with(c -> c.put("iss", "https://other.example")))), null);
    assertEquals(
        "upstream server_error: ID token issuer does not match the configured issuer",
        wrong.getMessage());
    for (String claim : List.of("iat", "nbf")) {
      var early =
          refused(
              token(
                  sign(
                      with(c -> {
                        c.put(claim, NOW + 300);
                        c.put("exp", NOW + 600);
                      }))),
              null);
      assertEquals(
          "upstream server_error: ID token is not valid yet. Check the client and provider clocks.",
          early.getMessage());
    }
  }

  @Test
  void acceptsAnIssuerSignedTokenForThisClient() throws Exception {
    DirectClient client = client();
    Map<String, Object> claims =
        with(c -> {
          c.put("nonce", "n-1");
          c.put("azp", "app");
          c.put("aud", List.of("app"));
          c.put("nbf", NOW);
        });
    claims.put("at_hash", atHash("at-1"));
    Map<String, Object> verified = client.verifyIdToken(token(sign(claims)), "n-1");
    assertEquals("user-1", verified.get("sub"));
    assertThrows(UnsupportedOperationException.class, () -> verified.put("x", 1));
    assertEquals(
        "user-1", client.verifyIdToken(token(sign("rs256-a", "RS256", claims())), null).get("sub"));
    // The key set is fetched once and kept.
    client.verifyIdToken(token(sign(claims())), "");
    assertEquals(1, server.requested.stream().filter((ISSUER + "/jwks")::equals).count());
  }

  @Test
  void refusesWhatTheIssuerDidNotSignForThisClient() {
    List<Map<String, Object>> invalid =
        List.of(
            with(c -> c.put("iss", "https://other.example")),
            with(c -> c.remove("sub")),
            with(c -> c.put("sub", "")),
            with(c -> c.put("aud", "other")),
            with(c -> c.put("aud", List.of("app", "api"))),
            with(c -> c.put("azp", "other")),
            with(c -> c.put("events", Map.of(LOGOUT, Map.of()))),
            with(c -> c.remove("iat")),
            with(c -> c.put("iat", NOW + 1)),
            with(c -> c.remove("exp")),
            with(c -> c.put("exp", NOW)),
            with(c -> c.put("exp", NOW - 20)),
            with(c -> c.put("nbf", NOW + 1)),
            with(c -> c.put("nbf", "soon")),
            with(c -> c.put("at_hash", "wrong")));
    for (Map<String, Object> claims : invalid) {
      assertSame(
          InvalidIdTokenException.Reason.INVALID,
          refused(token(sign(claims)), null).reason(),
          claims.toString());
    }
    assertSame(
        InvalidIdTokenException.Reason.INVALID,
        refused(token(sign("es256-b", "ES256", claims())), null).reason(),
        "a key the issuer does not publish");
    String signed = sign(claims());
    assertSame(
        InvalidIdTokenException.Reason.INVALID,
        refused(token(signed.substring(0, signed.length() - 4) + "AAAA"), null).reason());
    assertSame(
        InvalidIdTokenException.Reason.INVALID,
        refused(new ClientToken(Secret.of("at-1"), "Bearer", null, null, null, null), null)
            .reason());
    InvalidIdTokenException noIssuer =
        assertThrows(
            InvalidIdTokenException.class,
            () ->
                DirectClient.builder("app")
                    .endpoint("token_endpoint", ISSUER + "/token")
                    .transport(server)
                    .build()
                    .verifyIdToken(token(signed), null));
    assertEquals(ErrorCode.Standard.SERVER_ERROR, noIssuer.code());
  }

  @Test
  void checksTheNonce() {
    assertSame(
        InvalidIdTokenException.Reason.NONCE,
        refused(token(sign(claims())), "n-1").reason(),
        "sent but missing");
    assertSame(
        InvalidIdTokenException.Reason.NONCE,
        refused(token(sign(with(c -> c.put("nonce", "n-2")))), "n-1").reason());
    assertSame(
        InvalidIdTokenException.Reason.NONCE,
        refused(token(sign(with(c -> c.put("nonce", "n-1")))), null).reason(),
        "carried but not sent");
  }

  @Test
  void audiencePolicies() throws Exception {
    DirectClient client = client();
    String several = sign(with(c -> c.put("aud", List.of("app", "api"))));
    String severalWithAzp =
        sign(
            with(c -> {
              c.put("aud", List.of("app", "api"));
              c.put("azp", "app");
            }));
    String foreignAzp = sign(with(c -> c.put("azp", "web")));
    assertThrows(
        InvalidIdTokenException.class,
        () ->
            client.verifyIdToken(
                token(several), null, IdTokenAudiencePolicy.CONDITIONAL_AUTHORIZED_PARTY));
    client.verifyIdToken(
        token(severalWithAzp), null, IdTokenAudiencePolicy.CONDITIONAL_AUTHORIZED_PARTY);
    assertThrows(
        InvalidIdTokenException.class,
        () ->
            client.verifyIdToken(token(severalWithAzp), null, IdTokenAudiencePolicy.SOLE_AUDIENCE));
    client.verifyIdToken(token(several), null, IdTokenAudiencePolicy.AUDIENCE_ONLY);
    client.verifyIdToken(token(foreignAzp), null, IdTokenAudiencePolicy.AUDIENCE_ONLY);
    assertThrows(
        InvalidIdTokenException.class,
        () ->
            client.verifyIdToken(
                token(sign(with(c -> c.put("aud", "api")))),
                null,
                IdTokenAudiencePolicy.AUDIENCE_ONLY));
  }

  @Test
  void refusesHeadersAndAlgorithmsOutsideThePolicy() throws Exception {
    Map<String, Object> header = new LinkedHashMap<>();
    header.put("alg", "ES256");
    header.put("typ", "at+jwt");
    String accessTokenType = Jws.sign(header, claims(), Jwk.importPrivate(privateKey("es256-a")));
    refused(token(accessTokenType), null);
    header.put("typ", "JWT");
    DirectClient client = client();
    assertEquals(
        "user-1",
        client
            .verifyIdToken(
                token(Jws.sign(header, claims(), Jwk.importPrivate(privateKey("es256-a")))), null)
            .get("sub"));
    DirectClient esOnly =
        DirectClient.builder("app")
            .issuer(ISSUER)
            .clock(CLOCK)
            .transport(server)
            .idTokenAlgorithms(Set.of("ES256"))
            .build();
    assertThrows(
        InvalidIdTokenException.class,
        () -> esOnly.verifyIdToken(token(sign("rs256-a", "RS256", claims())), null));
    assertThrows(
        IllegalArgumentException.class,
        () -> DirectClient.builder("app").issuer(ISSUER).idTokenAlgorithms(Set.of()).build());
    assertThrows(
        IllegalArgumentException.class,
        () ->
            DirectClient.builder("app").issuer(ISSUER).idTokenAlgorithms(Set.of("HS256")).build());
  }

  @ParameterizedTest
  @ValueSource(strings = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
  void verifiesAnMlDsaTokenOnlyWhenItsLevelIsNamed(String alg) throws Exception {
    assumeTrue(
        Jws.isAvailable(alg),
        "ML-DSA is unavailable. Use a JDK that provides ML-DSA, such as JDK 24 or later or a JDK 21 build with ML-DSA support.");
    SigningKey key = SigningKey.generate(SigningAlgorithm.fromValue(alg).orElseThrow());
    publish(key.publicJwk());
    String idToken = key.signJwt(claims(), Map.of("typ", "JWT"));
    DirectClient named = accepting(alg);
    assertEquals("user-1", named.verifyIdToken(token(idToken), null).get("sub"));
    assertEquals(InvalidIdTokenException.Reason.INVALID, refused(token(idToken), null).reason());
    String[] parts = idToken.split("\\.", -1);
    String other =
        Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(
                Json.write(with(c -> c.put("sub", "user-2"))).getBytes(StandardCharsets.UTF_8));
    assertThrows(
        InvalidIdTokenException.class,
        () -> named.verifyIdToken(token(parts[0] + "." + other + "." + parts[2]), null));
  }

  @Test
  void anAkpKeyMustNameTheTokensMlDsaLevel() throws Exception {
    assumeTrue(
        Jws.isAvailable("ML-DSA-44"),
        "ML-DSA is unavailable. Use a JDK that provides ML-DSA, such as JDK 24 or later or a JDK 21 build with ML-DSA support.");
    SigningKey key = SigningKey.generate(SigningAlgorithm.ML_DSA_44);
    String idToken = key.signJwt(claims(), Map.of("typ", "JWT"));
    Map<String, Object> unnamed = new LinkedHashMap<>(key.publicJwk());
    unnamed.remove("alg");
    Map<String, Object> mislabeled = new LinkedHashMap<>(key.publicJwk());
    mislabeled.put("alg", "ML-DSA-65");
    for (Map<String, Object> jwk : List.of(unnamed, mislabeled)) {
      publish(jwk);
      DirectClient client = accepting("ML-DSA-44", "ML-DSA-65");
      assertThrows(InvalidIdTokenException.class, () -> client.verifyIdToken(token(idToken), null));
    }
  }

  @Test
  void refusesMlDsaAtConstructionWithoutProvider() {
    assumeTrue(!Jws.isAvailable("ML-DSA-44"));
    IllegalArgumentException e =
        assertThrows(IllegalArgumentException.class, () -> accepting("ML-DSA-44"));
    assertEquals(
        "ML-DSA-44 ID token verification is unavailable. Use a JDK that provides ML-DSA, such as JDK 24 or later or a JDK 21 build with ML-DSA support.",
        e.getMessage());
  }

  private void publish(Map<String, ?> jwk) {
    server.documents.put(ISSUER + "/jwks", Json.write(Map.of("keys", List.of(jwk))));
  }

  private DirectClient accepting(String... algorithms) {
    return DirectClient.builder("app")
        .issuer(ISSUER)
        .clock(CLOCK)
        .transport(server)
        .idTokenAlgorithms(Set.of(algorithms))
        .build();
  }

  @Test
  void anUnreachableKeySetIsTemporarilyUnavailable() {
    server.down = true;
    UpstreamOAuth2Exception e =
        assertThrows(
            UpstreamOAuth2Exception.class,
            () -> client().verifyIdToken(token(sign(claims())), null));
    assertEquals(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, e.code());
  }

  @Test
  void aConfiguredKeySetUrlIsUsed() throws Exception {
    server.documents.put(
        "https://keys.example/jwks", Json.write(Map.of("keys", List.of(publicKey("es256-a")))));
    DirectClient client =
        DirectClient.builder("app")
            .issuer(ISSUER)
            .endpoint("jwks_uri", "https://keys.example/jwks")
            .clock(CLOCK)
            .transport(server)
            .build();
    client.verifyIdToken(token(sign(claims())), null);
    assertTrue(server.requested.contains("https://keys.example/jwks"));
  }

  private String signIn(DirectClient client, AuthorizeOptions options) throws Exception {
    MemoryAuthRequestStorage storage = MemoryAuthRequestStorage.builder().clock(CLOCK).build();
    String url = client.authorize(storage, BINDING, options);
    String state = null;
    for (Map.Entry<String, String> pair : FormUrl.parse(URI.create(url).getRawQuery())) {
      if (pair.getKey().equals("state")) {
        state = pair.getValue();
      }
    }
    client.callback(
        storage,
        BINDING,
        REDIRECT,
        REDIRECT + "?code=c&iss=https%3A%2F%2Fas.example&state=" + state);
    return url;
  }

  @Test
  void aMaxAgeIsSentAndAuthTimeChecked() throws Exception {
    AuthorizeOptions options =
        AuthorizeOptions.builder(REDIRECT).scope(Scope.of("openid")).maxAge(300).build();
    server.issued = sign(with(c -> c.put("auth_time", NOW - 200)));
    String url = signIn(client(), options);
    assertTrue(url.contains("max_age=300"), url);

    for (long authTime : new long[] {NOW - 361, NOW + 61}) {
      server.issued = sign(with(c -> c.put("auth_time", authTime)));
      InvalidIdTokenException e =
          assertThrows(InvalidIdTokenException.class, () -> signIn(client(), options));
      assertSame(InvalidIdTokenException.Reason.AUTHENTICATION_AGE, e.reason());
    }
    server.issued = sign(claims());
    assertSame(
        InvalidIdTokenException.Reason.AUTHENTICATION_AGE,
        assertThrows(InvalidIdTokenException.class, () -> signIn(client(), options)).reason());
    server.issued = sign(with(c -> c.put("auth_time", "yesterday")));
    assertThrows(InvalidIdTokenException.class, () -> signIn(client(), options));

    // max_age=0 allows a sign-in within the request's lifetime, plus the minute of leeway.
    AuthorizeOptions zero =
        AuthorizeOptions.builder(REDIRECT).scope(Scope.of("openid")).maxAge(0).build();
    server.issued = sign(with(c -> c.put("auth_time", NOW - 600)));
    signIn(client(), zero);
    server.issued = sign(with(c -> c.put("auth_time", NOW - 661)));
    assertThrows(InvalidIdTokenException.class, () -> signIn(client(), zero));
  }

  @Test
  void aMaxAgeNeedsTheOpenidScope() {
    assertThrows(
        IllegalArgumentException.class,
        () -> signIn(client(), AuthorizeOptions.builder(REDIRECT).maxAge(60).build()));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            signIn(
                client(),
                AuthorizeOptions.builder(REDIRECT)
                    .scope(Scope.of("openid"))
                    .maxAge((1L << 53))
                    .build()));
  }

  @Test
  void anEndpointPinnedMaxAgeIsRecordedAndChecked() throws Exception {
    DirectClient pinned =
        DirectClient.builder("app")
            .issuer(ISSUER)
            .endpoint("authorization_endpoint", ISSUER + "/authorize?max_age=60&prompt=login")
            .clock(CLOCK)
            .transport(server)
            .build();
    AuthorizeOptions openid = AuthorizeOptions.builder(REDIRECT).scope(Scope.of("openid")).build();
    server.issued = sign(with(c -> c.put("auth_time", NOW - 30)));
    String url = signIn(pinned, openid);
    assertTrue(url.contains("max_age=60") && url.contains("prompt=login"), url);
    server.issued = sign(with(c -> c.put("auth_time", NOW - 200)));
    assertThrows(InvalidIdTokenException.class, () -> signIn(pinned, openid));

    // The request's own max_age wins over the pinned one.
    server.issued = sign(with(c -> c.put("auth_time", NOW - 200)));
    String own =
        signIn(
            pinned,
            AuthorizeOptions.builder(REDIRECT).scope(Scope.of("openid")).maxAge(300).build());
    assertTrue(own.contains("max_age=300") && !own.contains("max_age=60"), own);

    assertThrows(
        IllegalArgumentException.class,
        () -> signIn(pinned, AuthorizeOptions.builder(REDIRECT).build()),
        "a pinned max_age still needs openid");
    for (String query : List.of("max_age=-1", "max_age=1&max_age=2", "max_age=99999999999999999")) {
      DirectClient bad =
          DirectClient.builder("app")
              .issuer(ISSUER)
              .endpoint("authorization_endpoint", ISSUER + "/authorize?" + query)
              .clock(CLOCK)
              .transport(server)
              .build();
      UpstreamOAuth2Exception e =
          assertThrows(UpstreamOAuth2Exception.class, () -> signIn(bad, openid), query);
      assertEquals(ErrorCode.Standard.SERVER_ERROR, e.code());
    }
  }

  private static ClientToken live(@org.jspecify.annotations.Nullable String idToken) {
    return new ClientToken(
        Secret.of("at-1"),
        "Bearer",
        null,
        idToken == null ? null : Secret.of(idToken),
        null,
        Instant.ofEpochSecond(NOW + 60));
  }

  @Test
  void userInfoAudiencePolicy() throws Exception {
    server.documents.put(ISSUER + "/userinfo", "{\"sub\":\"user-1\"}");
    DirectClient client = client();
    IdTokenAudiencePolicy policy = IdTokenAudiencePolicy.CONDITIONAL_AUTHORIZED_PARTY;
    IllegalArgumentException error =
        assertThrows(
            IllegalArgumentException.class,
            () -> client.userInfo(live(null), null, IdTokenAudiencePolicy.AUDIENCE_ONLY));
    assertTrue(error.getMessage().contains("azp"));
    String cases =
        java.nio.file.Files.readString(
            Fixtures.repository().resolve("conformance/fixtures/userinfo-audience.json"));
    for (Object item : (List<?>) Fixtures.json(cases)) {
      Map<?, ?> row = (Map<?, ?>) item;
      String name = (String) row.get("name");
      Map<String, Object> claims = claims();
      claims.put("aud", row.get("aud"));
      if (row.containsKey("azp")) {
        claims.put("azp", row.get("azp"));
      }
      ClientToken token = live(sign(claims));
      assertThrows(InvalidIdTokenException.class, () -> client.userInfo(token, null), name);
      if (Boolean.TRUE.equals(row.get("accept"))) {
        assertEquals("user-1", client.userInfo(token, null, policy).get("sub"), name);
      } else {
        assertThrows(
            InvalidIdTokenException.class, () -> client.userInfo(token, null, policy), name);
      }
    }
  }

  @Test
  void userInfoMatchesTheVerifiedSubject() throws Exception {
    server.documents.put(ISSUER + "/userinfo", "{\"sub\":\"user-1\",\"email\":\"a@b.example\"}");
    DirectClient client = client();
    assertEquals("a@b.example", client.userInfo(live(sign(claims())), null).get("email"));
    assertEquals("user-1", client.userInfo(live(null), null).get("sub"));
    assertSame(
        InvalidIdTokenException.Reason.INVALID,
        assertThrows(InvalidIdTokenException.class, () -> client.userInfo(live(null), "n-1"))
            .reason(),
        "a nonce without an ID token");
    assertThrows(
        InvalidIdTokenException.class,
        () -> client.userInfo(live(sign(with(c -> c.put("iss", "x")))), null));

    server.documents.put(ISSUER + "/userinfo", "{\"sub\":\"user-2\"}");
    assertEquals(
        ErrorCode.Standard.SERVER_ERROR,
        assertThrows(
                UpstreamOAuth2Exception.class, () -> client.userInfo(live(sign(claims())), null))
            .code());
    for (String body : List.of("{\"sub\":\"\"}", "{}", "[1]", "not json")) {
      server.documents.put(ISSUER + "/userinfo", body);
      assertThrows(UpstreamOAuth2Exception.class, () -> client.userInfo(live(null), null), body);
    }
    server.documents.put(
        ISSUER + "/userinfo", "{\"sub\":\"user-1\",\"pad\":\"" + "x".repeat(262144) + "\"}");
    assertThrows(UpstreamOAuth2Exception.class, () -> client.userInfo(live(null), null));
    server.documents.remove(ISSUER + "/userinfo");
    assertEquals(
        ErrorCode.Standard.SERVER_ERROR,
        assertThrows(UpstreamOAuth2Exception.class, () -> client.userInfo(live(null), null))
            .code());
    assertThrows(
        IllegalArgumentException.class,
        () ->
            client.userInfo(
                new ClientToken(Secret.of(""), "Bearer", null, null, null, null), null));
  }

  @Test
  void userInfoTransportFailuresAreTemporarilyUnavailable() {
    HttpTransport failing =
        new HttpTransport() {
          @Override
          public HttpResponse send(HttpRequest request, HttpLimits limits)
              throws HttpTransportException {
            if (request.uri().getPath().equals("/userinfo")) {
              throw new HttpTransportException(HttpTransportException.Kind.FAILED, "down");
            }
            return server.send(request, limits);
          }
        };
    DirectClient client =
        DirectClient.builder("app")
            .issuer(ISSUER)
            .endpoint("userinfo_endpoint", "https://as.example:8443/userinfo")
            .clock(CLOCK)
            .transport(failing)
            .build();
    assertEquals(
        ErrorCode.Standard.TEMPORARILY_UNAVAILABLE,
        assertThrows(UpstreamOAuth2Exception.class, () -> client.userInfo(live(null), null))
            .code());
  }
}
