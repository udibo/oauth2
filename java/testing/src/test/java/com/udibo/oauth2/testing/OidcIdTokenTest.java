package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.ActorClaim;
import com.udibo.oauth2.AuthenticationContext;
import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.AuthorizationServerEndpoint;
import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.PasswordGrant;
import com.udibo.oauth2.PasswordGrantServices;
import com.udibo.oauth2.RefreshTokenGrant;
import com.udibo.oauth2.RefreshTokenGrantServices;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.SigningAlgorithm;
import com.udibo.oauth2.SigningKey;
import com.udibo.oauth2.SigningKeyProvider;
import com.udibo.oauth2.StaticSigningKeyProvider;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.User;
import com.udibo.oauth2.UserService;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class OidcIdTokenTest {
  record App(String id, Set<GrantType> grants, @Nullable SigningAlgorithm idTokenSignedResponseAlg)
      implements Client {}

  record Person(String id) implements User {}

  record Services(
      MemoryClientService<App, Person> clientService,
      MemoryTokenStore<App, Person> tokenService,
      TokenPolicy<App, Person> tokenPolicy,
      TokenGenerator<App, Person> tokenGenerator,
      UserService<Person> userService)
      implements PasswordGrantServices<App, Person>, RefreshTokenGrantServices<App, Person> {}

  private static final String ISSUER = "https://as.test";
  private static final App CLIENT =
      new App(
          "client-1", Set.of(GrantType.Standard.PASSWORD, GrantType.Standard.REFRESH_TOKEN), null);
  private static final App RSA_CLIENT =
      new App("rsa-client", Set.of(GrantType.Standard.PASSWORD), SigningAlgorithm.RS256);
  private static final Person USER = new Person("u1");
  private static final SigningKey ES = SigningKey.generate(SigningAlgorithm.ES256);
  private static final SigningKey RS = SigningKey.generate(SigningAlgorithm.RS256);

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryUserService<Person> users = MemoryUserService.create();
  private final MemoryClientService<App, Person> clients = MemoryClientService.create(users);
  private final MemoryTokenStore<App, Person> store =
      MemoryTokenStore.create(MemoryAuthorizationCodeService.create(), clock);
  private final Services services =
      new Services(
          clients,
          store,
          DefaultTokenPolicy.<App, Person>builder().clock(clock).build(),
          TokenGenerator.opaque(),
          users);
  private final AuthorizationServerContext<Services> context =
      AuthorizationServerContext.builder(services).issuer(ISSUER).build();

  OidcIdTokenTest() throws Exception {
    users.register(USER, "alice", Secret.of("pw"));
    clients.register(CLIENT, Secret.of("s3cret"), null);
    clients.register(RSA_CLIENT, Secret.of("s3cret"), null);
  }

  private AuthorizationServer.Builder<App, Person, Services> builder() {
    return AuthorizationServer.<App, Person, Services>builder(context)
        .clock(clock)
        .grant(PasswordGrant.<App, Person>builder().clock(clock).build())
        .grant(RefreshTokenGrant.<App, Person>builder().clock(clock).build());
  }

  private static HttpRequest post(String clientId, String body) {
    return HttpRequest.builder("POST", URI.create(ISSUER + "/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("authorization", BasicAuth.encode(clientId, "s3cret"))
        .body(body)
        .build();
  }

  private static HttpRequest get(String path) {
    return HttpRequest.builder("GET", URI.create(ISSUER + path)).build();
  }

  private static Map<String, @Nullable Object> json(HttpResponse response) {
    return Json.parseObject(response.body());
  }

  private Map<String, @Nullable Object> verify(@Nullable Object idToken, SigningKey key) {
    return SigningKey.verifyJwt((String) idToken, key.publicJwk(), clock, false).orElseThrow();
  }

  private HttpResponse passwordToken(
      AuthorizationServer<App, Person, Services> server, String scope) throws InterruptedException {
    return server.handleTokenRequest(
        post("client-1", "grant_type=password&username=alice&password=pw&scope=" + scope));
  }

  @Test
  void issuesAnIdTokenForTheOpenidScope() throws Exception {
    AuthorizationServer<App, Person, Services> server =
        builder()
            .signingKeys(new StaticSigningKeyProvider(List.of(ES, RS)))
            .userClaims((user, scope, client, event) ->
                Map.of("name", "Alice", "sub", "forged", "iss", "forged", "nonce", "forged"))
            .build();
    assertTrue(server.isOidcEnabled());
    HttpResponse response = passwordToken(server, "openid%20profile");
    assertEquals(200, response.status(), response.bodyText());
    Map<String, @Nullable Object> body = json(response);
    assertEquals("id_token", List.copyOf(body.keySet()).get(body.size() - 1));
    Map<String, @Nullable Object> claims = verify(body.get("id_token"), ES);
    assertEquals("u1", claims.get("sub"));
    assertEquals(ISSUER, claims.get("iss"));
    assertEquals("client-1", claims.get("aud"));
    assertEquals("Alice", claims.get("name"));
    long now = clock.instant().getEpochSecond();
    assertEquals(now, ((Number) claims.get("iat")).longValue());
    assertEquals(now + 3600, ((Number) claims.get("exp")).longValue());
    assertFalse(claims.containsKey("nonce"));
    assertFalse(claims.containsKey("auth_time"));
    assertFalse(claims.containsKey("acr"));
    assertFalse(claims.containsKey("act"));

    assertFalse(json(passwordToken(server, "profile")).containsKey("id_token"));
  }

  @Test
  void signsWithTheClientsAlgorithm() throws Exception {
    AuthorizationServer<App, Person, Services> server =
        builder().signingKeys(new StaticSigningKeyProvider(List.of(ES, RS))).build();
    HttpResponse response =
        server.handleTokenRequest(
            post("rsa-client", "grant_type=password&username=alice&password=pw&scope=openid"));
    assertEquals("rsa-client", verify(json(response).get("id_token"), RS).get("aud"));

    AuthorizationServer<App, Person, Services> esOnly =
        builder().signingKeys(new StaticSigningKeyProvider(List.of(ES))).build();
    HttpResponse refused =
        esOnly.handleTokenRequest(
            post("rsa-client", "grant_type=password&username=alice&password=pw&scope=openid"));
    assertEquals(500, refused.status());
    assertEquals("server_error", json(refused).get("error"));
  }

  @Test
  void issuesNoIdTokenWithoutSigningKeys() throws Exception {
    AuthorizationServer<App, Person, Services> server = builder().build();
    assertFalse(server.isOidcEnabled());
    assertFalse(json(passwordToken(server, "openid")).containsKey("id_token"));
    HttpResponse jwks = server.handleJwksRequest(get("/jwks"));
    assertEquals(404, jwks.status());
    assertEquals("not_found", json(jwks).get("error"));
    assertEquals(
        404, server.handleOidcMetadataRequest(get("/.well-known/openid-configuration")).status());
    Map<String, @Nullable Object> metadata =
        json(server.handleMetadataRequest(get("/.well-known/oauth-authorization-server")));
    assertFalse(metadata.containsKey("jwks_uri"));
    assertFalse(metadata.containsKey("id_token_signing_alg_values_supported"));
  }

  @Test
  void statesTheRecordedAuthenticationNonceAndActor() throws Exception {
    AuthorizationServer<App, Person, Services> server =
        builder()
            .signingKeys(new StaticSigningKeyProvider(List.of(ES)))
            .userClaims(
                (user, scope, client, event) -> Map.of("auth_time", 1, "acr", "forged", "act", "x"))
            .build();
    Instant authTime = Instant.parse("2025-12-31T23:59:30.900Z");
    Token<App, Person> token =
        Token.<App, Person>builder(Secret.of("at"), CLIENT)
            .user(USER)
            .scope(Scope.of("openid"))
            .nonce("n-1")
            .authenticationContext(
                new AuthenticationContext(authTime, "urn:acr:mfa", List.of("pwd")))
            .actor(new ActorClaim("agent", "agent-app", null))
            .build();
    Map<String, @Nullable Object> claims = verify(server.idToken(token, context), ES);
    assertEquals("n-1", claims.get("nonce"));
    assertEquals(authTime.getEpochSecond(), ((Number) claims.get("auth_time")).longValue());
    assertEquals("urn:acr:mfa", claims.get("acr"));
    assertEquals(Map.of("sub", "agent", "client_id", "agent-app"), claims.get("act"));

    Token<App, Person> bare =
        Token.<App, Person>builder(Secret.of("at2"), CLIENT)
            .user(USER)
            .scope(Scope.of("openid"))
            .authenticationContext(new AuthenticationContext(null, null, List.of()))
            .build();
    Map<String, @Nullable Object> plain = verify(server.idToken(bare, context), ES);
    assertFalse(plain.containsKey("auth_time"));
    assertFalse(plain.containsKey("acr"));
    assertFalse(plain.containsKey("act"));

    assertNull(
        server.idToken(
            Token.<App, Person>builder(Secret.of("m"), CLIENT).scope(Scope.of("openid")).build(),
            context));
    assertNull(
        server.idToken(
            Token.<App, Person>builder(Secret.of("n"), CLIENT).user(USER).build(), context));
    AuthorizationServerContext<Services> noIssuer =
        AuthorizationServerContext.builder(services).build();
    assertNull(server.idToken(token, noIssuer));
  }

  @Test
  void refusesAnIdTokenOverItsBudgetButLeavesItOutOfARefresh() throws Exception {
    String big = "x".repeat(4_000);
    AuthorizationServer<App, Person, Services> server =
        builder()
            .signingKeys(new StaticSigningKeyProvider(List.of(ES)))
            .userClaims((user, scope, client, event) -> Map.of("big", big))
            .build();
    HttpResponse refused = passwordToken(server, "openid");
    assertEquals(500, refused.status());

    AuthorizationServer<App, Person, Services> roomy =
        builder()
            .signingKeys(new StaticSigningKeyProvider(List.of(ES)))
            .userClaims((user, scope, client, event) -> Map.of("big", big))
            .maxIdTokenBytes(10_000)
            .build();
    Map<String, @Nullable Object> issued = json(passwordToken(roomy, "openid"));
    assertNotNull(issued.get("id_token"));
    String refreshToken = (String) issued.get("refresh_token");
    assertNotNull(refreshToken);
    clock.advance(Duration.ofSeconds(1));
    HttpResponse refreshed =
        server.handleTokenRequest(
            post("client-1", "grant_type=refresh_token&refresh_token=" + refreshToken));
    assertEquals(200, refreshed.status(), refreshed.bodyText());
    Map<String, @Nullable Object> body = json(refreshed);
    assertNotNull(body.get("refresh_token"));
    assertFalse(body.containsKey("id_token"));

    AuthorizationServer<App, Person, Services> unlimited =
        builder()
            .signingKeys(new StaticSigningKeyProvider(List.of(ES)))
            .userClaims((user, scope, client, event) -> Map.of("big", big))
            .maxIdTokenBytes(100)
            .noMaxIdTokenBytes()
            .build();
    HttpResponse again =
        unlimited.handleTokenRequest(
            post(
                "client-1", "grant_type=refresh_token&refresh_token=" + body.get("refresh_token")));
    assertNotNull(json(again).get("id_token"), again.bodyText());
    assertThrows(IllegalArgumentException.class, () -> builder().maxIdTokenBytes(0));
  }

  @Test
  void buildsTheIdTokenBeforeTheRefreshTokenRotates() throws Exception {
    java.util.concurrent.atomic.AtomicInteger calls =
        new java.util.concurrent.atomic.AtomicInteger();
    AuthorizationServer<App, Person, Services> server =
        builder()
            .signingKeys(new StaticSigningKeyProvider(List.of(ES)))
            .userClaims((user, scope, client, event) -> {
              if (calls.incrementAndGet() == 2) {
                throw new IllegalStateException("claims down");
              }
              return Map.of();
            })
            .build();
    String refreshToken = (String) json(passwordToken(server, "openid")).get("refresh_token");
    assertNotNull(refreshToken);
    HttpRequest refresh =
        post("client-1", "grant_type=refresh_token&refresh_token=" + refreshToken);
    assertEquals(500, server.handleTokenRequest(refresh).status());
    HttpResponse retried = server.handleTokenRequest(refresh);
    assertEquals(200, retried.status(), retried.bodyText());
    assertNotNull(json(retried).get("id_token"));
    assertEquals(3, calls.get());
  }

  @Test
  void servesTheJwksAndTheOpenidConfiguration() throws Exception {
    SigningKey old = SigningKey.generate(SigningAlgorithm.ES256);
    SigningKeyProvider keys =
        new com.udibo.oauth2.RotatingSigningKeyProvider(List.of(ES, RS), List.of(old));
    AuthorizationServer<App, Person, Services> server =
        builder().signingKeys(keys).acrValuesSupported(List.of("urn:acr:mfa")).build();
    HttpResponse jwks = server.handleJwksRequest(get("/jwks"));
    assertEquals(200, jwks.status());
    assertEquals("public, max-age=300", jwks.headers().first("cache-control").orElse(null));
    assertEquals(
        Map.of("keys", List.of(ES.publicJwk(), RS.publicJwk(), old.publicJwk())), json(jwks));

    HttpResponse oidc = server.handleOidcMetadataRequest(get("/.well-known/openid-configuration"));
    assertEquals(200, oidc.status(), oidc.bodyText());
    Map<String, @Nullable Object> metadata = json(oidc);
    assertEquals(ISSUER + "/jwks", metadata.get("jwks_uri"));
    assertEquals(List.of("ES256", "RS256"), metadata.get("id_token_signing_alg_values_supported"));
    assertEquals(List.of("public"), metadata.get("subject_types_supported"));
    assertFalse(metadata.containsKey("acr_values_supported"), "no authorization code grant");
    assertEquals(ISSUER + "/userinfo", metadata.get("userinfo_endpoint"));
    assertEquals(
        ISSUER + "/jwks", server.resolveEndpoints(get("/")).get(AuthorizationServerEndpoint.JWKS));

    SigningKeyProvider failing =
        new SigningKeyProvider() {
          @Override
          public SigningKey signingKey(@Nullable SigningAlgorithm alg) {
            return ES;
          }

          @Override
          public List<Map<String, Object>> publicJwks() {
            throw new IllegalStateException("key store down");
          }
        };
    HttpResponse down = builder().signingKeys(failing).build().handleJwksRequest(get("/jwks"));
    assertEquals(500, down.status());
    assertFalse(down.bodyText().contains("key store down"));
  }

  @Test
  void refusesToBuildWithoutKeysWhenOidcIsRequired() {
    IllegalArgumentException e =
        assertThrows(IllegalArgumentException.class, () -> builder().requireOidc(true).build());
    assertTrue(e.getMessage().startsWith("requireOidc is set but no signingKeys provider"));
    builder().requireOidc(true).signingKeys(new StaticSigningKeyProvider(List.of(ES))).build();
    builder().requireOidc(false).build();
    assertThrows(
        IllegalArgumentException.class, () -> builder().acrValuesSupported(List.of("")).build());
  }

  private HttpRequest userinfo(@Nullable String token) {
    HttpRequest.Builder b = HttpRequest.builder("GET", URI.create(ISSUER + "/userinfo"));
    if (token != null) {
      b.header("authorization", "Bearer " + token);
    }
    return b.build();
  }

  private String saved(@Nullable Person user, Scope scope, @Nullable ActorClaim actor) {
    String value = java.util.UUID.randomUUID().toString();
    store.save(
        Token.<App, Person>builder(Secret.of(value), CLIENT)
            .user(user)
            .scope(scope)
            .actor(actor)
            .accessTokenExpiresAt(clock.instant().plus(Duration.ofHours(1)))
            .build());
    return value;
  }

  @Test
  void answersUserInfoForAnOpenidToken() throws Exception {
    AuthorizationServer<App, Person, Services> server =
        builder()
            .signingKeys(new StaticSigningKeyProvider(List.of(ES)))
            .userClaims((user, scope, client, event) -> {
              assertEquals(CLIENT, client);
              return Map.of("name", "Alice", "sub", "forged", "act", "forged");
            })
            .build();
    HttpResponse response =
        server.handleUserInfoRequest(userinfo(saved(USER, Scope.of("openid", "profile"), null)));
    assertEquals(200, response.status(), response.bodyText());
    assertEquals("no-store", response.headers().first("cache-control").orElse(null));
    assertEquals(Map.of("name", "Alice", "sub", "u1"), json(response));

    String delegated = saved(USER, Scope.of("openid"), new ActorClaim("agent", "agent-app", null));
    assertEquals(
        Map.of("sub", "agent", "client_id", "agent-app"),
        json(server.handleUserInfoRequest(userinfo(delegated))).get("act"));

    HttpRequest form =
        HttpRequest.builder("POST", URI.create(ISSUER + "/userinfo"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body("access_token=" + saved(USER, Scope.of("openid"), null))
            .build();
    assertEquals(200, server.handleUserInfoRequest(form).status());
  }

  @Test
  void refusesUserInfoPerRfc6750() throws Exception {
    AuthorizationServer<App, Person, Services> server = builder().build();
    HttpResponse scopeless =
        server.handleUserInfoRequest(userinfo(saved(USER, Scope.of("profile"), null)));
    assertEquals(403, scopeless.status());
    assertEquals("insufficient_scope", json(scopeless).get("error"));
    assertTrue(
        scopeless.headers().first("www-authenticate").orElse("").contains("scope=\"openid\""));

    HttpResponse anonymous = server.handleUserInfoRequest(userinfo(null));
    assertEquals(401, anonymous.status());
    assertEquals(
        "Bearer realm=\"Service\"", anonymous.headers().first("www-authenticate").orElse(null));

    HttpResponse unknown = server.handleUserInfoRequest(userinfo("nope"));
    assertEquals(401, unknown.status());
    assertEquals("invalid_token", json(unknown).get("error"));

    HttpResponse machine =
        server.handleUserInfoRequest(userinfo(saved(null, Scope.of("openid"), null)));
    assertEquals(401, machine.status());
    assertEquals("invalid_token", json(machine).get("error"));
    assertTrue(
        machine.headers().first("www-authenticate").orElse("").contains("error=\"invalid_token\""));

    String expiring = saved(USER, Scope.of("openid"), null);
    clock.advance(Duration.ofHours(2));
    assertEquals(401, server.handleUserInfoRequest(userinfo(expiring)).status());
  }
}
