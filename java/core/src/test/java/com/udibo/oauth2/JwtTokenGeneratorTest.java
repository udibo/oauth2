package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.internal.Json;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class JwtTokenGeneratorTest {
  record App(
      String id,
      AccessTokenFormat accessTokenFormat,
      @Nullable SigningAlgorithm accessTokenSignedResponseAlg)
      implements Client {
    App(String id) {
      this(id, AccessTokenFormat.JWT, null);
    }
  }

  record Person(String id) implements User {}

  private static final String ISSUER = "https://auth.example.com";
  private static final Instant NOW = Instant.ofEpochSecond(1_700_000_000L);
  private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
  private static final SigningKey ES = SigningKey.generate(SigningAlgorithm.ES256);
  private static final SigningKey RS = SigningKey.generate(SigningAlgorithm.RS256);
  private static final SigningKeyProvider KEYS = new StaticSigningKeyProvider(List.of(ES, RS));
  private static final App APP = new App("app");
  private static final Person ADA = new Person("user-1");

  private static JwtTokenGenerator.Builder<App, Person> builder() {
    return JwtTokenGenerator.<App, Person>builder(KEYS, ISSUER).clock(CLOCK);
  }

  private static AccessTokenRequest<App, Person> request(
      App client,
      @Nullable Person user,
      @Nullable Scope scope,
      @Nullable Instant expiresAt,
      @Nullable String resource,
      AccessTokenExtensions extensions) {
    return new AccessTokenRequest<>(client, user, scope, null, expiresAt, resource, extensions);
  }

  private static Map<String, @Nullable Object> verify(Secret token, SigningKey key) {
    return SigningKey.verifyJwt(token.expose(), key.publicJwk(), CLOCK, false).orElseThrow();
  }

  private static Map<String, @Nullable Object> header(Secret token) {
    return Json.parseObject(Crypto.base64urlDecode(token.expose().split("\\.", -1)[0]));
  }

  @Test
  void issuesAnRfc9068AccessToken() throws Exception {
    Secret token =
        builder()
            .build()
            .generateAccessToken(
                request(
                    APP, ADA, Scope.of("read", "write"), null, null, AccessTokenExtensions.NONE));
    Map<String, @Nullable Object> claims = verify(token, ES);
    assertEquals("at+jwt", header(token).get("typ"));
    assertEquals(ES.kid(), header(token).get("kid"));
    assertEquals(ISSUER, claims.get("iss"));
    assertEquals("user-1", claims.get("sub"));
    assertEquals("app", claims.get("client_id"));
    assertEquals("app", claims.get("aud"));
    assertEquals(NOW.getEpochSecond(), ((Number) claims.get("iat")).longValue());
    assertEquals(NOW.getEpochSecond() + 3600, ((Number) claims.get("exp")).longValue());
    assertEquals("read write", claims.get("scope"));
    assertEquals(36, ((String) claims.get("jti")).length());
    assertFalse(claims.containsKey("act"));
    assertFalse(claims.containsKey("cnf"));
  }

  @Test
  void statesTheClientAsSubjectWithoutAUser() throws Exception {
    Secret token =
        builder()
            .build()
            .generateAccessToken(request(APP, null, null, null, null, AccessTokenExtensions.NONE));
    Map<String, @Nullable Object> claims = verify(token, ES);
    assertEquals("app", claims.get("sub"));
    assertFalse(claims.containsKey("scope"));
    Secret empty =
        builder()
            .build()
            .generateAccessToken(
                request(APP, null, Scope.EMPTY, null, null, AccessTokenExtensions.NONE));
    assertFalse(verify(empty, ES).containsKey("scope"));
  }

  @Test
  void refusesAnInvalidSubjectAsServerError() {
    OAuth2Exception e =
        assertThrows(
            OAuth2Exception.class,
            () ->
                builder()
                    .build()
                    .generateAccessToken(
                        request(
                            APP, new Person("app"), null, null, null, AccessTokenExtensions.NONE)));
    assertEquals(ErrorCode.Standard.SERVER_ERROR, e.code());
  }

  @Test
  void clampsExpToTheStoredExpiryAndTheLifetime() throws Exception {
    JwtTokenGenerator<App, Person> generator = builder().lifetime(Duration.ofMinutes(10)).build();
    Secret early =
        generator.generateAccessToken(
            request(
                APP,
                ADA,
                null,
                NOW.plusSeconds(90).plusMillis(999),
                null,
                AccessTokenExtensions.NONE));
    assertEquals(NOW.getEpochSecond() + 90, ((Number) verify(early, ES).get("exp")).longValue());
    Secret late =
        generator.generateAccessToken(
            request(APP, ADA, null, NOW.plusSeconds(86_400), null, AccessTokenExtensions.NONE));
    assertEquals(NOW.getEpochSecond() + 600, ((Number) verify(late, ES).get("exp")).longValue());
    assertThrows(IllegalArgumentException.class, () -> builder().lifetime(Duration.ZERO));
    assertThrows(IllegalArgumentException.class, () -> builder().lifetime(Duration.ofSeconds(-1)));
  }

  @Test
  void restrictsTheAudienceToTheResourceThenTheConfiguredAudience() throws Exception {
    JwtTokenGenerator<App, Person> generator =
        builder().audience("https://api.example.com").build();
    Secret plain =
        generator.generateAccessToken(
            request(APP, ADA, null, null, null, AccessTokenExtensions.NONE));
    assertEquals("https://api.example.com", verify(plain, ES).get("aud"));
    Secret bound =
        generator.generateAccessToken(
            request(APP, ADA, null, null, "https://other.example.com", AccessTokenExtensions.NONE));
    assertEquals("https://other.example.com", verify(bound, ES).get("aud"));
  }

  @Test
  void statesTheActorAndTheConfirmation() throws Exception {
    ActorClaim actor = new ActorClaim("agent", "agent-app", new ActorClaim("bot", "bot-app", null));
    Secret token =
        builder()
            .build()
            .generateAccessToken(
                request(
                    APP,
                    ADA,
                    null,
                    null,
                    null,
                    new AccessTokenExtensions(actor, new TokenConfirmation("thumb"))));
    Map<String, @Nullable Object> claims = verify(token, ES);
    assertEquals(
        Map.of(
            "sub",
            "agent",
            "client_id",
            "agent-app",
            "act",
            Map.of("sub", "bot", "client_id", "bot-app")),
        claims.get("act"));
    assertEquals(Map.of("jkt", "thumb"), claims.get("cnf"));
  }

  @Test
  void signsWithTheClientsAlgorithm() throws Exception {
    App rsa = new App("rsa-app", AccessTokenFormat.JWT, SigningAlgorithm.RS256);
    Secret token =
        builder()
            .build()
            .generateAccessToken(request(rsa, ADA, null, null, null, AccessTokenExtensions.NONE));
    assertEquals("RS256", header(token).get("alg"));
    assertEquals("rsa-app", verify(token, RS).get("client_id"));
    App mlDsa = new App("pq-app", AccessTokenFormat.JWT, SigningAlgorithm.ML_DSA_44);
    OAuth2Exception e =
        assertThrows(
            OAuth2Exception.class,
            () ->
                builder()
                    .build()
                    .generateAccessToken(
                        request(mlDsa, ADA, null, null, null, AccessTokenExtensions.NONE)));
    assertTrue(e.getMessage().contains("client pq-app requests ML-DSA-44 access tokens"));
  }

  @Test
  void issuesOpaqueTokensForAnOpaqueClientAndAsRefreshTokens() throws Exception {
    App opaque = new App("opaque-app", AccessTokenFormat.OPAQUE, null);
    JwtTokenGenerator<App, Person> generator = builder().build();
    Secret token =
        generator.generateAccessToken(
            request(opaque, ADA, null, null, null, AccessTokenExtensions.NONE));
    assertEquals(43, token.expose().length());
    assertFalse(token.expose().contains("."));
    Secret refresh = generator.generateRefreshToken(new RefreshTokenRequest<>(APP, ADA, null));
    assertEquals(43, refresh.expose().length());
    assertNotEquals(
        refresh.expose(),
        generator.generateRefreshToken(new RefreshTokenRequest<>(APP, ADA, null)).expose());
  }

  @Test
  void mergesUserClaimsUnderTheProtocolClaims() throws Exception {
    Map<String, @Nullable Object> extra = new HashMap<>();
    extra.put("name", "Ada");
    extra.put("missing", null);
    for (String name :
        List.of(
            "iss", "sub", "aud", "client_id", "iat", "exp", "jti", "scope", "scp", "act", "cnf")) {
      extra.put(name, "shadow");
    }
    AuthenticationContext context = new AuthenticationContext(NOW, "urn:acr", List.of("pwd"));
    JwtTokenGenerator<App, Person> generator =
        builder()
            .userClaims((user, scope, client, authenticationContext) -> {
              assertEquals(ADA, user);
              assertEquals(Scope.of("read"), scope);
              assertEquals(APP, client);
              assertEquals(context, authenticationContext);
              return extra;
            })
            .build();
    Secret token =
        generator.generateAccessToken(
            new AccessTokenRequest<>(
                APP, ADA, Scope.of("read"), context, null, null, AccessTokenExtensions.NONE));
    Map<String, @Nullable Object> claims = verify(token, ES);
    assertEquals("Ada", claims.get("name"));
    assertFalse(claims.containsKey("missing"));
    assertFalse(claims.containsKey("scp"));
    assertFalse(claims.containsKey("act"));
    assertFalse(claims.containsKey("cnf"));
    assertEquals("user-1", claims.get("sub"));
    assertEquals(ISSUER, claims.get("iss"));
    assertEquals("read", claims.get("scope"));
  }

  @Test
  void neverCallsUserClaimsForAMachineToken() throws Exception {
    AtomicInteger calls = new AtomicInteger();
    JwtTokenGenerator<App, Person> generator =
        builder()
            .userClaims((user, scope, client, context) -> {
              calls.incrementAndGet();
              return Map.of("name", "x");
            })
            .build();
    Secret token =
        generator.generateAccessToken(
            request(APP, null, null, null, null, AccessTokenExtensions.NONE));
    assertEquals(0, calls.get());
    assertFalse(verify(token, ES).containsKey("name"));
  }

  @Test
  void refusesATokenOverItsBudget() throws Exception {
    JwtTokenGenerator<App, Person> small = builder().maxTokenBytes(200).build();
    OAuth2Exception e =
        assertThrows(
            OAuth2Exception.class,
            () ->
                small.generateAccessToken(
                    request(APP, ADA, null, null, null, AccessTokenExtensions.NONE)));
    assertEquals(ErrorCode.Standard.SERVER_ERROR, e.code());
    assertTrue(e.getMessage().contains("the ES256 access token for client app is "));
    assertTrue(e.getMessage().contains("bytes, over the 200-byte maxTokenBytes budget"));
    JwtTokenGenerator<App, Person> unlimited =
        builder()
            .maxTokenBytes(200)
            .noMaxTokenBytes()
            .userClaims((user, scope, client, context) -> Map.of("big", "x".repeat(10_000)))
            .build();
    assertTrue(
        unlimited
                .generateAccessToken(
                    request(APP, ADA, null, null, null, AccessTokenExtensions.NONE))
                .expose()
                .length()
            > 10_000);
    JwtTokenGenerator<App, Person> defaults =
        builder()
            .userClaims((user, scope, client, context) -> Map.of("big", "x".repeat(8_000)))
            .build();
    assertThrows(
        OAuth2Exception.class,
        () ->
            defaults.generateAccessToken(
                request(APP, ADA, null, null, null, AccessTokenExtensions.NONE)));
    IllegalArgumentException zero =
        assertThrows(IllegalArgumentException.class, () -> builder().maxTokenBytes(0));
    assertEquals("maxTokenBytes must be a positive number of bytes", zero.getMessage());
  }
}
