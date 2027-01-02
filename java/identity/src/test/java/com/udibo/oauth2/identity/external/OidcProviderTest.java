package com.udibo.oauth2.identity.external;

import static com.udibo.oauth2.identity.external.ProviderTestSupport.privateKey;
import static com.udibo.oauth2.identity.external.ProviderTestSupport.publicKey;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.ClientAuthMethod;
import com.udibo.oauth2.MemoryDiscoveryCache;
import com.udibo.oauth2.Pkce;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.identity.external.ProviderTestSupport.MovableClock;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class OidcProviderTest {
  private static final String ISSUER = "https://idp.example";
  private static final String CLIENT_ID = "app";
  private static final long NOW = 1_800_000_000L;
  private static final String REDIRECT_URI = "https://app.example/cb";
  private static final String NONCE = "n-1";
  private static final String ACCESS_TOKEN = "at-1";

  /** A fake provider: discovery, JWKS, token and UserInfo endpoints. */
  static class FakeIdp implements HttpTransport {
    final Map<String, @Nullable Object> metadata = new LinkedHashMap<>();
    Map<String, @Nullable Object> claims = new LinkedHashMap<>();
    Map<String, @Nullable Object> header = new LinkedHashMap<>();
    String signingKid = "es256-a";
    List<String> published = new ArrayList<>(List.of("es256-a", "rs256-a"));
    int jwksStatus = 200;
    @Nullable String tokenBody;
    int tokenStatus = 200;
    @Nullable String userInfoBody = "{\"sub\":\"user-1\",\"name\":\"Ada UserInfo\"}";
    int userInfoStatus = 200;
    @Nullable String rawIdToken;
    int jwksFetches;
    final List<HttpRequest> requests = new ArrayList<>();

    FakeIdp() {
      metadata.put("issuer", ISSUER);
      metadata.put("authorization_endpoint", ISSUER + "/authorize");
      metadata.put("token_endpoint", ISSUER + "/token");
      metadata.put("userinfo_endpoint", ISSUER + "/userinfo");
      metadata.put("jwks_uri", ISSUER + "/jwks");
      claims.put("iss", ISSUER);
      claims.put("aud", CLIENT_ID);
      claims.put("sub", "user-1");
      claims.put("email", "ada@idp.example");
      claims.put("email_verified", true);
      claims.put("name", "Ada");
      claims.put("nonce", NONCE);
      claims.put("iat", NOW - 10);
      claims.put("exp", NOW + 600);
      claims.put("at_hash", OidcProvider.accessTokenHash(ACCESS_TOKEN));
      header.put("alg", "ES256");
    }

    String idToken() {
      if (rawIdToken != null) {
        return rawIdToken;
      }
      Map<String, @Nullable Object> h = new LinkedHashMap<>(header);
      if (!h.containsKey("kid")) {
        h.put("kid", signingKid);
      }
      return Jws.sign(h, claims, Jwk.importPrivate(privateKey(signingKid)));
    }

    private static HttpResponse json(int status, String body) {
      return HttpResponse.of(status, HttpHeaders.of("content-type", "application/json"), body);
    }

    @Override
    public HttpResponse send(HttpRequest request, HttpLimits limits) {
      requests.add(request);
      String path = request.uri().getPath();
      return switch (path) {
        case "/.well-known/oauth-authorization-server", "/.well-known/openid-configuration" ->
            json(200, Json.write(metadata));
        case "/jwks" -> {
          jwksFetches++;
          List<Object> keys = new ArrayList<>();
          for (String kid : published) {
            keys.add(publicKey(kid));
          }
          yield json(jwksStatus, Json.write(Map.of("keys", keys)));
        }
        case "/token" ->
            json(
                tokenStatus,
                tokenBody != null
                    ? tokenBody
                    : "{\"access_token\":\""
                        + ACCESS_TOKEN
                        + "\",\"token_type\":\"Bearer\",\"expires_in\":300,\"id_token\":\""
                        + idToken()
                        + "\"}");
        case "/userinfo" ->
            userInfoBody == null ? json(404, "") : json(userInfoStatus, userInfoBody);
        default -> json(404, "{}");
      };
    }
  }

  private final MovableClock clock = new MovableClock(Instant.ofEpochSecond(NOW));

  private OidcProvider provider(FakeIdp idp, Consumer<OidcProvider.Builder> configure)
      throws ExternalAuthException {
    OidcProvider.Builder builder =
        OidcProvider.builder(ISSUER, CLIENT_ID)
            .clientSecret(Secret.of("s3cret"))
            .clock(clock)
            .transport(idp);
    configure.accept(builder);
    return builder.build();
  }

  private OidcProvider provider(FakeIdp idp) throws ExternalAuthException {
    return provider(idp, b -> {});
  }

  private static ExternalProfileInput input() {
    return new ExternalProfileInput(
        Secret.of("code-1"), REDIRECT_URI, Secret.of("v".repeat(43)), NONCE, null);
  }

  private ExternalAuthException refused(FakeIdp idp, ExternalAuthErrorCode code)
      throws ExternalAuthException {
    return refused(provider(idp), code);
  }

  private static ExternalAuthException refused(OidcProvider provider, ExternalAuthErrorCode code) {
    ExternalAuthException error =
        assertThrows(ExternalAuthException.class, () -> provider.fetchProfile(input()));
    assertEquals(code, error.code(), error.getMessage());
    return error;
  }

  @Test
  void signsInAndMergesUserInfo() throws Exception {
    FakeIdp idp = new FakeIdp();
    OidcProvider provider = provider(idp, b -> b.discoveryCache(MemoryDiscoveryCache.create()));
    assertEquals("oidc", provider.id());
    assertEquals("OpenID Connect", provider.displayName());
    assertEquals(ISSUER, provider.issuer());
    assertEquals(List.of("openid", "email", "profile"), provider.defaultScopes());
    assertTrue(provider.usesPkce());
    assertTrue(provider.usesNonce());
    Secret verifier = Pkce.generateCodeVerifier();
    String url =
        provider.buildAuthorizationUrl(
            new ExternalAuthorizationUrlInput(
                REDIRECT_URI, "st", verifier, NONCE, List.of("openid", "email"), "login"));
    assertEquals(
        ISSUER
            + "/authorize?response_type=code&client_id=app"
            + "&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid+email&state=st&nonce=n-1"
            + "&code_challenge="
            + Pkce.codeChallenge(verifier)
            + "&code_challenge_method=S256&prompt=login",
        url);
    ExternalProfile profile = provider.fetchProfile(input());
    assertEquals("oidc", profile.provider());
    assertEquals("user-1", profile.subject());
    assertEquals("Ada UserInfo", profile.name());
    assertEquals("ada@idp.example", profile.email());
    assertTrue(profile.emailVerified());
    assertEquals(ISSUER, profile.raw().get("iss"));
    HttpRequest token =
        idp.requests.stream().filter(r -> r.uri().getPath().equals("/token")).findFirst().get();
    assertTrue(token.headers().first("authorization").orElseThrow().startsWith("Basic "));
    HttpRequest info =
        idp.requests.stream().filter(r -> r.uri().getPath().equals("/userinfo")).findFirst().get();
    assertEquals("Bearer at-1", info.headers().first("authorization").orElseThrow());
    assertTrue(provider.toString().contains(ISSUER));
    assertFalse(provider.toString().contains("s3cret"));
    // A second sign-in reuses the cached JWKS.
    provider.fetchProfile(input());
    assertEquals(1, idp.jwksFetches);
  }

  @Test
  void googleIsAnOidcProvider() throws Exception {
    OidcProvider google =
        OidcProvider.google("g-1", Secret.of("x")).scopes(List.of("openid")).build();
    assertEquals("google", google.id());
    assertEquals("Google", google.displayName());
    assertEquals("https://accounts.google.com", google.issuer());
    assertEquals(List.of("openid"), google.defaultScopes());
    assertEquals("ignore", AzpPolicy.IGNORE.value());
    assertEquals("conditional", AzpPolicy.CONDITIONAL.value());
  }

  @Test
  void refusesAnInsecureIssuer() throws Exception {
    for (String issuer : List.of("http://idp.example", "not a url", "/relative", "ftp://x")) {
      ExternalAuthException error =
          assertThrows(
              ExternalAuthException.class, () -> OidcProvider.builder(issuer, CLIENT_ID).build());
      assertEquals(ExternalAuthErrorCode.CONFIGURATION, error.code());
    }
    // DirectClient allows http only on a literal loopback address.
    assertThrows(
        ExternalAuthException.class,
        () -> OidcProvider.builder("http://localhost:8080", CLIENT_ID).build());
    OidcProvider.builder("http://127.0.0.1", CLIENT_ID).build();
    OidcProvider.builder("http://[::1]:9000", CLIENT_ID).build();
    ExternalAuthException query =
        assertThrows(
            ExternalAuthException.class,
            () -> OidcProvider.builder("https://idp.example?x=1", CLIENT_ID).build());
    assertTrue(query.getMessage().contains("could not build the OpenID Connect client"));
    assertThrows(
        IllegalArgumentException.class,
        () -> OidcProvider.builder(ISSUER, CLIENT_ID).clockTolerance(Duration.ofSeconds(-1)));
  }

  @Test
  void discoveryProblemsAreConfiguration() throws Exception {
    FakeIdp wrongIssuer = new FakeIdp();
    wrongIssuer.metadata.put("issuer", "https://other.example");
    ExternalAuthException error = refused(wrongIssuer, ExternalAuthErrorCode.CONFIGURATION);
    assertTrue(error.getMessage().contains("OIDC discovery failed"), error.getMessage());

    FakeIdp insecure = new FakeIdp();
    insecure.metadata.put("jwks_uri", "http://idp.example/jwks");
    refused(insecure, ExternalAuthErrorCode.CONFIGURATION);

    FakeIdp noAuthorize = new FakeIdp();
    noAuthorize.metadata.remove("authorization_endpoint");
    ExternalAuthException url =
        assertThrows(
            ExternalAuthException.class,
            () ->
                provider(noAuthorize)
                    .buildAuthorizationUrl(
                        new ExternalAuthorizationUrlInput(
                            REDIRECT_URI, "st", null, null, List.of(), null)));
    assertEquals(ExternalAuthErrorCode.CONFIGURATION, url.code());
    assertTrue(url.getMessage().contains("authorization_endpoint"));

    FakeIdp noJwks = new FakeIdp();
    noJwks.metadata.remove("jwks_uri");
    assertTrue(
        refused(noJwks, ExternalAuthErrorCode.CONFIGURATION).getMessage().contains("jwks_uri"));
  }

  @Test
  void checksTheCallbackIssuerTheProviderAdvertises() throws Exception {
    FakeIdp idp = new FakeIdp();
    idp.metadata.put("authorization_response_iss_parameter_supported", true);
    refused(idp, ExternalAuthErrorCode.INVALID_CALLBACK);
    ExternalProfile profile =
        provider(idp)
            .fetchProfile(
                new ExternalProfileInput(
                    Secret.of("c"), REDIRECT_URI, Secret.of("v".repeat(43)), NONCE, ISSUER));
    assertEquals("user-1", profile.subject());
  }

  @Test
  void tokenExchangeFailures() throws Exception {
    FakeIdp idp = new FakeIdp();
    idp.tokenStatus = 400;
    idp.tokenBody = "{\"error\":\"invalid_grant\",\"error_description\":\"code\\nused\"}";
    ExternalAuthException grant = refused(idp, ExternalAuthErrorCode.PROVIDER_ERROR);
    assertTrue(
        grant.getMessage().contains("token exchange failed (invalid_grant: code"),
        grant.getMessage());
    assertTrue(grant.getMessage().contains("redirectUri does not exactly match"));
    idp.tokenBody = "{\"error\":\"invalid_client\"}";
    idp.tokenStatus = 401;
    assertTrue(
        refused(idp, ExternalAuthErrorCode.PROVIDER_ERROR)
            .getMessage()
            .contains("rejected the client credentials"));
    idp.tokenBody = "{\"error\":\"temporarily_unavailable\"}";
    idp.tokenStatus = 503;
    assertTrue(
        refused(idp, ExternalAuthErrorCode.PROVIDER_ERROR)
            .getMessage()
            .contains("if this persists"));
    ExternalAuthException noVerifier =
        assertThrows(
            ExternalAuthException.class,
            () ->
                provider(new FakeIdp())
                    .fetchProfile(
                        new ExternalProfileInput(Secret.of("c"), REDIRECT_URI, null, NONCE, null)));
    assertEquals(ExternalAuthErrorCode.PROVIDER_ERROR, noVerifier.code());
    FakeIdp noIdToken = new FakeIdp();
    noIdToken.tokenBody = "{\"access_token\":\"at\",\"token_type\":\"Bearer\"}";
    assertTrue(
        refused(noIdToken, ExternalAuthErrorCode.PROVIDER_ERROR)
            .getMessage()
            .contains("contained no id_token"));
  }

  @Test
  void anEchoedSecretStaysOutOfTheErrorAndItsCause() throws Exception {
    for (String member :
        List.of(
            "\"error_description\":\"no client has acme-secret\"",
            "\"error_description\":\"" + "x".repeat(190) + "acme-secret\"",
            "\"error_description\":\"" + "x".repeat(300) + "acme-secret\"",
            "\"error_description\":\"" + "x".repeat(502) + "acme-secret\"",
            "\"error_uri\":\"https://idp.example/e?s=acme-secret\"")) {
      FakeIdp idp = new FakeIdp();
      idp.tokenStatus = 401;
      idp.tokenBody = "{\"error\":\"invalid_client\"," + member + "}";
      OidcProvider acme =
          OidcProvider.builder(ISSUER, "client")
              .clientSecret(Secret.of("acme-secret"))
              .transport(idp)
              .build();
      ExternalAuthException error = refused(acme, ExternalAuthErrorCode.PROVIDER_ERROR);
      assertFalse(error.getMessage().contains("acme-sec"), error.getMessage());
      assertEquals(null, error.getCause());
    }
  }

  @Test
  void redactsACredentialHoweverTheProviderWritesIt() {
    SentCredentials sent = new SentCredentials().with("abc~def+ghij/kl");
    for (String written :
        List.of(
            "abc~def+ghij/kl",
            "abc%7Edef%2Bghij%2Fkl",
            "abc~def%2Bghij%2Fkl",
            "abc~def%2bghij%2fkl",
            "abc~def+ghij\\/kl")) {
      assertEquals("sent [REDACTED].", sent.redact("sent " + written + "."));
    }
  }

  @Test
  void redactsQuicklyWhenTheCallbackCodeIsVeryLong() {
    SentCredentials sent = new SentCredentials().with("/".repeat(100_000));
    assertTimeoutPreemptively(Duration.ofSeconds(2), () -> sent.redact("x".repeat(200)));
  }

  @Test
  void refusesAMethodWithoutASecretForAPublicClient() {
    for (ClientAuthMethod method : ClientAuthMethod.values()) {
      OidcProvider.Builder builder =
          OidcProvider.builder(ISSUER, "client").tokenEndpointAuthMethod(method);
      assertEquals(
          ExternalAuthErrorCode.CONFIGURATION,
          assertThrows(ExternalAuthException.class, builder::build).code());
    }
  }

  @Test
  void refusesAnUnverifiableIdToken() throws Exception {
    FakeIdp unknownKey = new FakeIdp();
    unknownKey.published = new ArrayList<>(List.of("es256-b"));
    assertTrue(
        refused(unknownKey, ExternalAuthErrorCode.PROVIDER_ERROR)
            .getMessage()
            .contains("has no ES256 key with kid \"es256-a\""));
    // The set was fetched moments ago, so the unknown kid does not fetch it again yet.
    assertEquals(1, unknownKey.jwksFetches);
    OidcProvider rotating = provider(unknownKey);
    refused(rotating, ExternalAuthErrorCode.PROVIDER_ERROR);
    clock.now = clock.now.plusSeconds(31);
    unknownKey.published.add("es256-a");
    assertEquals("user-1", rotating.fetchProfile(input()).subject());
    assertEquals(3, unknownKey.jwksFetches);
    clock.now = Instant.ofEpochSecond(NOW);

    FakeIdp forged = new FakeIdp();
    forged.signingKid = "es256-b";
    forged.header.put("kid", "es256-a");
    assertTrue(
        refused(forged, ExternalAuthErrorCode.PROVIDER_ERROR)
            .getMessage()
            .contains("signature did not verify"));

    FakeIdp rsa = new FakeIdp();
    rsa.signingKid = "rs256-a";
    rsa.header.put("alg", "RS256");
    assertEquals("user-1", provider(rsa).fetchProfile(input()).subject());

    FakeIdp hs = new FakeIdp();
    hs.rawIdToken =
        b64("{\"alg\":\"HS256\"}") + "." + b64(Json.write(hs.claims)) + "." + b64("sig");
    assertTrue(
        refused(hs, ExternalAuthErrorCode.PROVIDER_ERROR)
            .getMessage()
            .contains("signed with \"HS256\", which is not one of ES256, RS256"));

    String payload = b64(Json.write(new FakeIdp().claims));
    for (String[] bad :
        new String[][] {
          {"a.b", "malformed id_token."},
          {"." + payload + ".c2ln", "malformed id_token header"},
          {b64("[]") + "." + payload + ".c2ln", "malformed id_token header"},
          {b64("{\"alg\":\"ES256\"}") + ".!!.c2ln", "malformed id_token payload"},
          {b64("{\"alg\":\"ES256\"}") + "." + payload + ".", "malformed signature"},
          {b64("{\"alg\":\"ES256\",\"crit\":[\"x\"]}") + "." + payload + ".c2ln", "\"crit\""},
          {b64("{\"alg\":\"ES256\",\"typ\":\"at+jwt\"}") + "." + payload + ".c2ln", "typ"},
          {b64("{\"alg\":\"ES256\",\"kid\":7}") + "." + payload + ".c2ln", "not a string"},
        }) {
      FakeIdp idp = new FakeIdp();
      idp.rawIdToken = bad[0];
      String message = refused(idp, ExternalAuthErrorCode.PROVIDER_ERROR).getMessage();
      assertTrue(message.contains(bad[1]), message);
    }
    FakeIdp typed = new FakeIdp();
    typed.header.put("typ", "JWT");
    assertEquals("user-1", provider(typed).fetchProfile(input()).subject());
  }

  private static String b64(String text) {
    return java.util.Base64.getUrlEncoder()
        .withoutPadding()
        .encodeToString(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
  }

  @Test
  void aFailedJwksFetchIsNotRetriedAtOnce() throws Exception {
    FakeIdp idp = new FakeIdp();
    idp.jwksStatus = 500;
    OidcProvider provider = provider(idp);
    assertTrue(
        refused(provider, ExternalAuthErrorCode.PROVIDER_ERROR)
            .getMessage()
            .contains("JWKS endpoint responded with HTTP 500"));
    idp.jwksStatus = 200;
    assertTrue(
        refused(provider, ExternalAuthErrorCode.PROVIDER_ERROR)
            .getMessage()
            .contains("not asking again yet"));
    clock.now = clock.now.plusSeconds(31);
    idp.claims.put("iat", NOW + 20);
    idp.claims.put("exp", NOW + 600);
    assertEquals("user-1", provider.fetchProfile(input()).subject());
    assertEquals(2, idp.jwksFetches);
    // After the TTL the set is fetched again.
    clock.now = clock.now.plus(Duration.ofHours(1));
    idp.claims.put("iat", clock.now.getEpochSecond());
    idp.claims.put("exp", clock.now.getEpochSecond() + 60);
    provider.fetchProfile(input());
    assertEquals(3, idp.jwksFetches);

    OidcProvider other =
        provider(
            new FakeIdp() {
              @Override
              public HttpResponse send(HttpRequest request, HttpLimits limits) {
                if (request.uri().getPath().equals("/jwks")) {
                  return HttpResponse.of(200, HttpHeaders.EMPTY, "{\"keys\":1}");
                }
                return super.send(request, limits);
              }
            });
    assertTrue(
        refused(other, ExternalAuthErrorCode.PROVIDER_ERROR)
            .getMessage()
            .contains("has no \"keys\" array"));
  }

  @Test
  void checksTheClaims() throws Exception {
    Object[][] cases = {
      {"iss", "https://evil.example", "\"iss\" is \"https://evil.example\""},
      {"aud", "other", "\"aud\" (other) does not include clientId \"app\""},
      {"aud", List.of("app", "other"), "\"azp\" (undefined) is not this clientId"},
      {"azp", "other", "\"azp\" (other) is not this clientId"},
      {"exp", NOW - 121, "is expired"},
      {"exp", "soon", "is expired"},
      {"iat", NOW + 121, "\"iat\" (" + (NOW + 121) + ") is not a time at or before now plus 120s"},
      {"nbf", NOW + 121, "\"nbf\""},
      {"iat", "x", "\"iat\" (x)"},
    };
    for (Object[] c : cases) {
      FakeIdp idp = new FakeIdp();
      idp.claims.put((String) c[0], c[1]);
      String message = refused(idp, ExternalAuthErrorCode.PROVIDER_ERROR).getMessage();
      assertTrue(message.contains((String) c[2]), message);
    }
    FakeIdp noIat = new FakeIdp();
    noIat.claims.remove("iat");
    assertTrue(
        refused(noIat, ExternalAuthErrorCode.PROVIDER_ERROR).getMessage().contains("no \"iat\""));
    FakeIdp noExp = new FakeIdp();
    noExp.claims.remove("exp");
    refused(noExp, ExternalAuthErrorCode.PROVIDER_ERROR);
    FakeIdp nonce = new FakeIdp();
    nonce.claims.put("nonce", "other");
    refused(nonce, ExternalAuthErrorCode.NONCE_MISMATCH);
    FakeIdp noSub = new FakeIdp();
    noSub.claims.remove("sub");
    noSub.userInfoBody = null;
    assertTrue(
        refused(noSub, ExternalAuthErrorCode.PROVIDER_ERROR)
            .getMessage()
            .contains("missing the required \"sub\""));
    FakeIdp atHash = new FakeIdp();
    atHash.claims.put("at_hash", "wrong");
    assertTrue(
        refused(atHash, ExternalAuthErrorCode.PROVIDER_ERROR).getMessage().contains("at_hash"));

    // Within the tolerance, and with the azp check off.
    FakeIdp lenient = new FakeIdp();
    lenient.claims.put("exp", NOW - 100);
    lenient.claims.put("nbf", NOW + 100);
    lenient.claims.put("aud", List.of("app", "other"));
    lenient.claims.put("azp", "other");
    lenient.claims.remove("at_hash");
    assertEquals(
        "user-1", provider(lenient, b -> b.azp(AzpPolicy.IGNORE)).fetchProfile(input()).subject());
    refused(
        provider(lenient, b -> b.azp(AzpPolicy.IGNORE).clockTolerance(Duration.ofSeconds(10))),
        ExternalAuthErrorCode.PROVIDER_ERROR);
  }

  @Test
  void userInfoRules() throws Exception {
    FakeIdp other = new FakeIdp();
    other.userInfoBody = "{\"sub\":\"user-2\"}";
    assertTrue(
        refused(other, ExternalAuthErrorCode.PROVIDER_ERROR)
            .getMessage()
            .contains("UserInfo response's \"sub\" does not match"));

    for (String body : new String[] {"{", "[1]"}) {
      FakeIdp broken = new FakeIdp();
      broken.userInfoBody = body;
      assertEquals("Ada", provider(broken).fetchProfile(input()).name());
    }
    FakeIdp failing = new FakeIdp();
    failing.userInfoStatus = 500;
    assertEquals("Ada", provider(failing).fetchProfile(input()).name());

    FakeIdp unverified = new FakeIdp();
    unverified.userInfoBody =
        "{\"sub\":\"user-1\",\"email\":\"new@idp.example\",\"iss\":\"x\",\"__proto__\":1}";
    ExternalProfile changed = provider(unverified).fetchProfile(input());
    assertEquals("new@idp.example", changed.email());
    assertFalse(changed.emailVerified());
    assertEquals(ISSUER, changed.raw().get("iss"));
    assertFalse(changed.raw().containsKey("__proto__"));

    FakeIdp same = new FakeIdp();
    same.userInfoBody = "{\"sub\":\"user-1\",\"email\":\"ada@idp.example\"}";
    assertTrue(provider(same).fetchProfile(input()).emailVerified());

    FakeIdp explicit = new FakeIdp();
    explicit.claims.put("email_verified", false);
    explicit.userInfoBody =
        "{\"sub\":\"user-1\",\"email\":\"ada@idp.example\",\"email_verified\":true}";
    assertTrue(provider(explicit).fetchProfile(input()).emailVerified());

    FakeIdp blank = new FakeIdp();
    blank.userInfoBody = "{\"sub\":\"user-1\",\"email\":\"\",\"email_verified\":false}";
    ExternalProfile kept = provider(blank).fetchProfile(input());
    assertEquals("ada@idp.example", kept.email());
    assertTrue(kept.emailVerified());

    FakeIdp none = new FakeIdp();
    none.metadata.remove("userinfo_endpoint");
    assertNull(provider(none).fetchProfile(input()).picture());
  }

  @Test
  void refusesARedirectAndAnInsecureRequest() throws Exception {
    FakeIdp redirecting =
        new FakeIdp() {
          @Override
          public HttpResponse send(HttpRequest request, HttpLimits limits) {
            if (request.uri().getPath().equals("/jwks")) {
              return HttpResponse.of(302, HttpHeaders.of("location", "https://x"), "");
            }
            return super.send(request, limits);
          }
        };
    assertTrue(
        refused(redirecting, ExternalAuthErrorCode.PROVIDER_ERROR)
            .getMessage()
            .contains("redirect (HTTP 302)"));
  }
}
