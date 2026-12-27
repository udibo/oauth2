package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AccessTokenRequest;
import com.udibo.oauth2.ActorClaim;
import com.udibo.oauth2.AuthenticatedClient;
import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientAuthenticationMethod;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.Form;
import com.udibo.oauth2.GrantServices;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.JwtTokenGenerator;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.ResourcePolicyContext;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.ScopeDecision;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.SigningAlgorithm;
import com.udibo.oauth2.SigningKey;
import com.udibo.oauth2.SigningKeyProvider;
import com.udibo.oauth2.StaticSigningKeyProvider;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenConfirmation;
import com.udibo.oauth2.TokenExchangeEvent;
import com.udibo.oauth2.TokenExchangeGrant;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.TokenRequest;
import com.udibo.oauth2.TokenRequestBinding;
import com.udibo.oauth2.TokenStore;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.User;
import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class TokenExchangeGrantTest {
  record App(String id, Set<GrantType> grants) implements Client {}

  record Person(String id) implements User {}

  private static final App AGENT = new App("agent", Set.of(GrantType.Standard.TOKEN_EXCHANGE));
  private static final App SUBJECT_CLIENT = new App("web", Set.of());
  private static final Person USER = new Person("u1");
  private static final String AT = TokenExchangeGrant.ACCESS_TOKEN_TYPE;

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryUserService<Person> users = MemoryUserService.create();
  private final MemoryClientService<App, Person> clients = MemoryClientService.create(users);
  private final MemoryTokenStore<App, Person> store =
      MemoryTokenStore.create(MemoryAuthorizationCodeService.create(), clock);
  private TokenPolicy<App, Person> policy =
      DefaultTokenPolicy.<App, Person>builder().clock(clock).build();

  TokenExchangeGrantTest() throws Exception {
    users.register(USER, "alice", Secret.of("pw"));
    clients.register(AGENT, Secret.of("s3cret"), null);
    clients.register(SUBJECT_CLIENT);
  }

  private GrantServices<App, Person> services(TokenStore<App, Person> tokens) {
    return GrantServices.of(clients, tokens, policy, TokenGenerator.opaque());
  }

  private TokenExchangeGrant.Builder<App, Person> builder() {
    return TokenExchangeGrant.<App, Person>builder().clock(clock);
  }

  private String saved(App client, @Nullable Person user, @Nullable Scope scope) {
    return saved(
        Token.<App, Person>builder(Secret.of(UUID.randomUUID().toString()), client)
            .user(user)
            .scope(scope)
            .accessTokenExpiresAt(clock.instant().plus(Duration.ofHours(1)))
            .build());
  }

  private String saved(Token<App, Person> token) {
    store.save(token);
    return token.accessToken().expose();
  }

  private IssuedToken<App, Person> exchange(TokenExchangeGrant<App, Person> grant, String... form)
      throws Exception {
    return exchange(grant, store, TokenRequestBinding.NONE, form);
  }

  private IssuedToken<App, Person> exchange(
      TokenExchangeGrant<App, Person> grant,
      TokenStore<App, Person> tokens,
      TokenRequestBinding binding,
      String... form)
      throws Exception {
    return grant.token(
        TokenRequest.of(
            HttpRequest.builder("POST", URI.create("https://as.test/token")).build(),
            Form.of(form)),
        services(tokens),
        new AuthenticatedClient<>(AGENT, ClientAuthenticationMethod.CLIENT_SECRET_BASIC),
        binding);
  }

  private OAuth2Exception refused(TokenExchangeGrant<App, Person> grant, String... form) {
    return assertThrows(OAuth2Exception.class, () -> exchange(grant, form));
  }

  private static String[] subject(String token, String... more) {
    List<String> all = new ArrayList<>(List.of("subject_token", token, "subject_token_type", AT));
    all.addAll(List.of(more));
    return all.toArray(String[]::new);
  }

  @Test
  void describesItself() {
    TokenExchangeGrant<App, Person> grant = builder().build();
    assertEquals("urn:ietf:params:oauth:grant-type:token-exchange", grant.grantType());
    assertFalse(grant.issuesIdToken());
    assertEquals(AT, grant.issuedTokenType());
    assertFalse(grant.settings().allowRefreshToken());
    assertEquals(4, grant.maxActorDepth());
    assertNull(grant.resourcePolicy());
    assertEquals(TokenExchangeGrant.PARAMETERS, grant.singletonParameters());
    assertThrows(IllegalArgumentException.class, () -> builder().maxActorDepth(0));
    assertThrows(IllegalArgumentException.class, () -> builder().maxActorDepth(9));
  }

  @Test
  void delegatesToTheClientAndStoresTheExchangeLink() throws Exception {
    String subject = saved(SUBJECT_CLIENT, USER, Scope.of("read"));
    IssuedToken<App, Person> issued = exchange(builder().build(), subject(subject));
    assertInstanceOf(IssuedToken.Access.class, issued);
    Token<App, Person> token = issued.token();
    assertEquals(new ActorClaim("agent", "agent", null), token.actor());
    assertEquals(Crypto.sha256Hex(subject), token.exchangedFrom());
    assertEquals(USER, token.user());
    assertEquals(AGENT, token.client());
    assertEquals(Scope.of("read"), token.scope());
    store.revoke(subject, TokenTypeHint.ACCESS_TOKEN);
    assertNull(store.getToken(token.accessToken().expose()), "revoking the subject ends it");
  }

  @Test
  void namesTheActorTokensSubjectAndNestsChains() throws Exception {
    String actorToken = saved(AGENT, new Person("bot"), Scope.of("read"));
    String subject =
        saved(
            Token.<App, Person>builder(Secret.of("subj"), SUBJECT_CLIENT)
                .user(USER)
                .scope(Scope.of("read"))
                .actor(new ActorClaim("earlier", "earlier-client", null))
                .build());
    Token<App, Person> token =
        exchange(
                builder().build(),
                subject(subject, "actor_token", actorToken, "actor_token_type", AT))
            .token();
    assertEquals(
        new ActorClaim("bot", "agent", new ActorClaim("earlier", "earlier-client", null)),
        token.actor());

    String machine = saved(AGENT, null, Scope.of("read"));
    String plain = saved(SUBJECT_CLIENT, USER, Scope.of("read"));
    assertEquals(
        new ActorClaim("agent", "agent", null),
        exchange(builder().build(), subject(plain, "actor_token", machine, "actor_token_type", AT))
            .token()
            .actor());
  }

  @Test
  void refusesBadActorTokens() throws Exception {
    TokenExchangeGrant<App, Person> grant = builder().build();
    String subject = saved(SUBJECT_CLIENT, USER, null);
    String foreign = saved(SUBJECT_CLIENT, USER, null);
    assertEquals(
        "invalid token exchange",
        refused(grant, subject(subject, "actor_token", foreign, "actor_token_type", AT))
            .description());
    saved(
        Token.<App, Person>builder(Secret.of("ex"), AGENT).user(USER).exchangedFrom("abc").build());
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST,
        refused(grant, subject(subject, "actor_token", "ex", "actor_token_type", AT)).code());
    String acting =
        saved(
            Token.<App, Person>builder(Secret.of("acting"), AGENT)
                .user(USER)
                .actor(new ActorClaim("x", "y", null))
                .build());
    assertEquals(
        "invalid token exchange",
        refused(grant, subject(subject, "actor_token", acting, "actor_token_type", AT))
            .description());
    String expired =
        saved(
            Token.<App, Person>builder(Secret.of("old"), AGENT)
                .user(USER)
                .accessTokenExpiresAt(clock.instant())
                .build());
    assertEquals(
        "invalid token exchange",
        refused(grant, subject(subject, "actor_token", expired, "actor_token_type", AT))
            .description());
    assertEquals(
        "invalid token exchange",
        refused(grant, subject(subject, "actor_token", Secret.PLACEHOLDER, "actor_token_type", AT))
            .description());
  }

  @Test
  void refusesBadSubjectTokensAndParameters() throws Exception {
    TokenExchangeGrant<App, Person> grant = builder().build();
    String machine = saved(SUBJECT_CLIENT, null, null);
    assertEquals("invalid token exchange", refused(grant, subject(machine)).description());
    assertEquals("invalid token exchange", refused(grant, subject("unknown")).description());
    assertEquals(
        "invalid token exchange", refused(grant, subject(Secret.PLACEHOLDER)).description());
    String expired =
        saved(
            Token.<App, Person>builder(Secret.of("gone"), SUBJECT_CLIENT)
                .user(USER)
                .accessTokenExpiresAt(clock.instant())
                .build());
    assertEquals("invalid token exchange", refused(grant, subject(expired)).description());
    String live = saved(SUBJECT_CLIENT, USER, null);
    assertEquals(ErrorCode.Standard.INVALID_REQUEST, refused(grant, "subject_token", live).code());
    assertEquals(
        "invalid subject_token",
        refused(grant, "subject_token", "", "subject_token_type", AT).description());
    assertEquals(
        "unsupported subject_token_type",
        refused(grant, "subject_token", live, "subject_token_type", "jwt").description());
    assertEquals(
        "actor_token and actor_token_type must be sent together",
        refused(grant, subject(live, "actor_token", live)).description());
    assertEquals(
        "unsupported actor_token_type",
        refused(grant, subject(live, "actor_token", live, "actor_token_type", "x")).description());
    assertEquals(
        "unsupported requested_token_type",
        refused(grant, subject(live, "requested_token_type", "x")).description());
  }

  @Test
  void boundsTheActorDepth() throws Exception {
    String subject =
        saved(
            Token.<App, Person>builder(Secret.of("deep"), SUBJECT_CLIENT)
                .user(USER)
                .actor(new ActorClaim("a", "a", new ActorClaim("b", "b", null)))
                .build());
    assertEquals(
        "invalid token exchange",
        refused(builder().maxActorDepth(2).build(), subject(subject)).description());
    assertNotNull(exchange(builder().maxActorDepth(3).build(), subject(subject)));
  }

  @Test
  void enforcesMayActAndTheHooks() throws Exception {
    String named =
        saved(
            Token.<App, Person>builder(Secret.of("named"), SUBJECT_CLIENT)
                .user(USER)
                .claims(Map.of("may_act", Map.of("sub", "agent", "iss", "https://as.test")))
                .build());
    assertEquals(
        "invalid token exchange",
        refused(builder().build(), subject(named)).description(),
        "a may_act issuer needs the grant's issuer");
    assertNotNull(exchange(builder().issuer("https://as.test").build(), subject(named)));
    String other =
        saved(
            Token.<App, Person>builder(Secret.of("other"), SUBJECT_CLIENT)
                .user(USER)
                .claims(Map.of("may_act", Map.of("client_id", "someone-else")))
                .build());
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST, refused(builder().build(), subject(other)).code());
    String odd =
        saved(
            Token.<App, Person>builder(Secret.of("odd"), SUBJECT_CLIENT)
                .user(USER)
                .claims(Map.of("may_act", "agent"))
                .build());
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST, refused(builder().build(), subject(odd)).code());

    String plain = saved(SUBJECT_CLIENT, USER, null);
    assertEquals(
        "invalid token exchange",
        refused(builder().mayAct(c -> false).build(), subject(plain)).description());
    assertNull(
        exchange(builder().impersonation(c -> true).build(), subject(plain)).token().actor());
    assertNotNull(
        exchange(builder().impersonation(c -> false).build(), subject(plain)).token().actor());
  }

  private static final SigningKey KEY = SigningKey.generate(SigningAlgorithm.ES256);
  private static final SigningKeyProvider KEYS = new StaticSigningKeyProvider(List.of(KEY));

  private String signedSubject(Map<String, Object> mayAct, Duration lifetime) throws Exception {
    JwtTokenGenerator<App, Person> generator =
        JwtTokenGenerator.<App, Person>builder(KEYS, "https://issuer.example")
            .clock(clock)
            .lifetime(lifetime)
            .userClaims((user, scope, client, context) -> Map.of("may_act", mayAct))
            .build();
    Secret token = generator.generateAccessToken(AccessTokenRequest.of(SUBJECT_CLIENT, USER));
    return saved(
        Token.<App, Person>builder(token, SUBJECT_CLIENT)
            .user(USER)
            .accessTokenExpiresAt(clock.instant().plus(Duration.ofHours(1)))
            .build());
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> cases(String file) throws Exception {
    Path path =
        Path.of(System.getProperty("udibo.repository.dir", "../.."))
            .resolve("conformance/vectors/" + file);
    return (List<Map<String, Object>>) Json.parseObject(Files.readAllBytes(path)).get("cases");
  }

  @Test
  @SuppressWarnings("unchecked")
  void checksSignedExpiryEvenWhenTheStoreSuppliesClaims() throws Exception {
    for (Map<String, Object> row : cases("subject-expiry.json")) {
      String name = (String) row.get("name");
      String signed = KEY.signJwt((Map<String, @Nullable Object>) row.get("claims"), Map.of());
      String raw =
          saved(
              Token.<App, Person>builder(Secret.of(signed), SUBJECT_CLIENT)
                  .user(USER)
                  .claims(Map.of("exp", 4102444800L))
                  .build());
      TokenExchangeGrant.Builder<App, Person> grant =
          builder().clock(ManualClock.at(Instant.ofEpochSecond(1000))).signingKeys(KEYS);
      if (row.get("allow") instanceof String issuer) {
        grant.allowMissingSubjectExpiryForIssuer(issuer);
      }
      if (Boolean.TRUE.equals(row.get("accepted"))) {
        assertNotNull(exchange(grant.build(), subject(raw)).token().actor(), name);
      } else {
        assertEquals(
            ErrorCode.Standard.INVALID_REQUEST, refused(grant.build(), subject(raw)).code(), name);
      }
    }
  }

  @Test
  void enforcesMayActFromASignedSubjectTokenTheStoreReturnsWithoutClaims() throws Exception {
    String refusedToken = signedSubject(Map.of("sub", "someone-else"), Duration.ofHours(1));
    OAuth2Exception e = refused(builder().signingKeys(KEYS).build(), subject(refusedToken));
    assertEquals("invalid token exchange", e.description());
    String allowed =
        signedSubject(Map.of("sub", "agent", "client_id", "agent"), Duration.ofHours(1));
    assertNotNull(exchange(builder().signingKeys(KEYS).build(), subject(allowed)).token().actor());
  }

  @Test
  void refusesASignedSubjectTokenWithoutSigningKeys() throws Exception {
    String signed = signedSubject(Map.of("sub", "agent"), Duration.ofHours(1));
    assertEquals(
        ErrorCode.Standard.SERVER_ERROR, refused(builder().build(), subject(signed)).code());
    String shaped =
        saved(Token.<App, Person>builder(Secret.of("a.b.c"), SUBJECT_CLIENT).user(USER).build());
    assertEquals(
        ErrorCode.Standard.SERVER_ERROR, refused(builder().build(), subject(shaped)).code());
  }

  @Test
  void refusesASignedSubjectTokenNoConfiguredKeyVerifies() throws Exception {
    String signed = signedSubject(Map.of("sub", "agent"), Duration.ofHours(1));
    SigningKeyProvider other =
        new StaticSigningKeyProvider(List.of(SigningKey.generate(SigningAlgorithm.ES256)));
    OAuth2Exception e = refused(builder().signingKeys(other).build(), subject(signed));
    assertEquals(ErrorCode.Standard.INVALID_REQUEST, e.code());
    assertEquals("invalid token exchange", e.description());
  }

  @Test
  void refusesASignedSubjectTokenPastItsExp() throws Exception {
    String signed = signedSubject(Map.of("sub", "agent"), Duration.ofMinutes(1));
    clock.advance(Duration.ofMinutes(2));
    OAuth2Exception e = refused(builder().signingKeys(KEYS).build(), subject(signed));
    assertEquals("invalid token exchange", e.description());
  }

  @Test
  void attenuatesTheScopeAndExpiry() throws Exception {
    TokenExchangeGrant<App, Person> grant = builder().build();
    String subject =
        saved(
            Token.<App, Person>builder(Secret.of("s"), SUBJECT_CLIENT)
                .user(USER)
                .scope(Scope.of("read", "write"))
                .accessTokenExpiresAt(clock.instant().plus(Duration.ofMinutes(10)))
                .build());
    Token<App, Person> narrowed = exchange(grant, subject(subject, "scope", "read")).token();
    assertEquals(Scope.of("read"), narrowed.scope());
    assertFalse(
        narrowed.accessTokenExpiresAt().isAfter(clock.instant().plus(Duration.ofMinutes(10))));
    assertEquals(
        ErrorCode.Standard.INVALID_SCOPE,
        refused(grant, subject(subject, "scope", "admin")).code());
    String actor = saved(AGENT, new Person("bot"), Scope.of("read"));
    assertEquals(
        ErrorCode.Standard.INVALID_SCOPE,
        refused(
                grant,
                subject(subject, "scope", "write", "actor_token", actor, "actor_token_type", AT))
            .code());
    String unscoped = saved(SUBJECT_CLIENT, USER, null);
    assertEquals(
        ErrorCode.Standard.INVALID_SCOPE,
        refused(grant, subject(unscoped, "scope", "read")).code());

    TokenPolicy<App, Person> defaults = policy;
    policy =
        new TokenPolicy<>() {
          @Override
          public ScopeDecision acceptedScope(App c, @Nullable Person u, @Nullable Scope s) {
            return ScopeDecision.grant(Scope.of("read", "write", "admin"));
          }

          @Override
          public @Nullable Instant accessTokenExpiresAt(
              App c, @Nullable Person u, @Nullable Scope s) throws Exception {
            return defaults.accessTokenExpiresAt(c, u, s);
          }

          @Override
          public @Nullable Instant refreshTokenExpiresAt(App c, Person u, @Nullable Scope s)
              throws Exception {
            return defaults.refreshTokenExpiresAt(c, u, s);
          }

          @Override
          public @Nullable Instant refreshTokenFamilyExpiresAt(
              App c, @Nullable Person u, Instant f, @Nullable Scope s) throws Exception {
            return defaults.refreshTokenFamilyExpiresAt(c, u, f, s);
          }
        };
    assertEquals(ErrorCode.Standard.INVALID_SCOPE, refused(grant, subject(subject)).code());
  }

  @Test
  void decidesTheTarget() throws Exception {
    String subject = saved(SUBJECT_CLIENT, USER, null);
    String api = "https://api.test/";
    assertEquals(
        ErrorCode.Standard.INVALID_TARGET,
        refused(builder().build(), subject(subject, "resource", api)).code());
    List<ResourcePolicyContext> asked = new ArrayList<>();
    TokenExchangeGrant<App, Person> withPolicy =
        builder()
            .resourceIndicators((c, u, r, s, ctx) -> {
              asked.add(ctx);
              return r == null || r.equals(api);
            })
            .build();
    assertEquals(api, exchange(withPolicy, subject(subject, "resource", api)).token().resource());
    assertEquals(api, exchange(withPolicy, subject(subject, "audience", api)).token().resource());
    assertEquals(TokenExchangeGrant.GRANT_TYPE, asked.get(0).grantType());
    assertEquals(
        ErrorCode.Standard.INVALID_TARGET,
        refused(withPolicy, subject(subject, "resource", "https://other.test/")).code());
    assertEquals(
        "resource and audience disagree",
        refused(withPolicy, subject(subject, "resource", api, "audience", "https://x.test/"))
            .description());
    assertEquals(
        ErrorCode.Standard.INVALID_TARGET,
        refused(withPolicy, subject(subject, "audience", api, "audience", api)).code());
    assertEquals(
        ErrorCode.Standard.INVALID_TARGET,
        refused(withPolicy, subject(subject, "resource", "not a uri")).code());

    String bound =
        saved(
            Token.<App, Person>builder(Secret.of("bound"), SUBJECT_CLIENT)
                .user(USER)
                .resource(api)
                .build());
    assertEquals(api, exchange(builder().build(), subject(bound)).token().resource());
    assertEquals(api, exchange(withPolicy, subject(bound)).token().resource());
  }

  @Test
  void auditsEveryOutcome() throws Exception {
    List<TokenExchangeEvent<App, Person>> events = new ArrayList<>();
    TokenExchangeGrant<App, Person> grant = builder().onExchange(events::add).build();
    String subject = saved(SUBJECT_CLIENT, USER, Scope.of("read"));
    exchange(grant, subject(subject));
    refused(grant, subject("unknown"));
    assertTrue(events.get(0).issued());
    assertEquals(USER, events.get(0).user());
    assertEquals("web", events.get(0).subjectClientId());
    assertEquals(Crypto.sha256Hex(subject), events.get(0).exchangedFrom());
    assertEquals(Scope.of("read"), events.get(0).scope());
    assertNotNull(events.get(0).expiresAt());
    assertFalse(events.get(1).issued());
    assertInstanceOf(OAuth2Exception.class, events.get(1).error());
    assertNull(events.get(1).user());

    TokenExchangeGrant<App, Person> failing =
        builder()
            .onExchange(e -> {
              throw new IllegalStateException("audit down");
            })
            .build();
    assertNotNull(exchange(failing, subject(subject)), "a failing audit hook changes nothing");
  }

  @Test
  void requiresTheProofKeyOfABoundToken() throws Exception {
    String bound =
        saved(
            Token.<App, Person>builder(Secret.of("dpop"), SUBJECT_CLIENT)
                .user(USER)
                .confirmation(new TokenConfirmation("thumb"))
                .build());
    assertEquals(
        "invalid token exchange", refused(builder().build(), subject(bound)).description());
  }

  /** A store that drops what it is asked to keep, or loses the token before the read-back. */
  private final class Lossy extends ForwardingTokenStore<App, Person> {
    boolean dropActor;
    boolean dropOnRead;
    boolean vanish;
    boolean failRevoke;

    Lossy() {
      super(store);
    }

    @Override
    public @Nullable Token<App, Person> getToken(String accessToken) {
      Token<App, Person> token = store.getToken(accessToken);
      if (token == null || (vanish && token.exchangedFrom() != null)) {
        return null;
      }
      return dropOnRead && token.exchangedFrom() != null
          ? token.toBuilder().exchangedFrom(null).build()
          : token;
    }

    @Override
    public Token<App, Person> save(Token<App, Person> token) {
      Token<App, Person> kept = dropActor ? token.toBuilder().actor(null).build() : token;
      return store.save(kept);
    }

    @Override
    public boolean revoke(String value, TokenTypeHint tokenType) {
      if (failRevoke) {
        throw new IllegalStateException("revoke failed");
      }
      return store.revoke(value, tokenType);
    }
  }

  @Test
  void refusesAndRevokesWhatTheStoreDidNotKeep() throws Exception {
    String subject = saved(SUBJECT_CLIENT, USER, null);
    TokenExchangeGrant<App, Person> grant = builder().build();
    Lossy dropsActor = new Lossy();
    dropsActor.dropActor = true;
    OAuth2Exception e =
        assertThrows(
            OAuth2Exception.class,
            () -> exchange(grant, dropsActor, TokenRequestBinding.NONE, subject(subject)));
    assertEquals(ErrorCode.Standard.SERVER_ERROR, e.code());

    Lossy dropsOnRead = new Lossy();
    dropsOnRead.dropOnRead = true;
    dropsOnRead.failRevoke = true;
    assertEquals(
        ErrorCode.Standard.SERVER_ERROR,
        assertThrows(
                OAuth2Exception.class,
                () -> exchange(grant, dropsOnRead, TokenRequestBinding.NONE, subject(subject)))
            .code());

    Lossy vanishes = new Lossy();
    vanishes.vanish = true;
    assertEquals(
        "grant was revoked",
        assertThrows(
                OAuth2Exception.class,
                () -> exchange(grant, vanishes, TokenRequestBinding.NONE, subject(subject)))
            .description());
  }

  @Test
  void admitsAPublicClientOnlyWhenAllowed() throws Exception {
    App mobile = new App("mobile", Set.of(GrantType.Standard.TOKEN_EXCHANGE));
    clients.register(mobile);
    HttpRequest request =
        HttpRequest.builder("POST", URI.create("https://as.test/token"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body("client_id=mobile")
            .build();
    TokenRequest tokenRequest = TokenRequest.of(request, Form.parse(request.body()));
    OAuth2Exception e =
        assertThrows(
            OAuth2Exception.class,
            () -> builder().build().authenticateClient(tokenRequest, services(store)));
    assertEquals(ErrorCode.Standard.INVALID_CLIENT, e.code());
    assertEquals(
        mobile,
        builder()
            .allowPublicClient(c -> c.id().equals("mobile"))
            .build()
            .authenticateClient(tokenRequest, services(store))
            .client());
    assertThrows(
        OAuth2Exception.class,
        () ->
            builder()
                .allowPublicClient(c -> false)
                .build()
                .authenticateClient(tokenRequest, services(store)));
  }

  @Test
  void theTokenEndpointStatesTheIssuedTokenType() throws Exception {
    AuthorizationServer<App, Person, GrantServices<App, Person>> server =
        AuthorizationServer.<App, Person, GrantServices<App, Person>>builder(
                AuthorizationServerContext.builder(services(store))
                    .issuer("https://as.test")
                    .build())
            .clock(clock)
            .grant(builder().build())
            .build();
    String subject = saved(SUBJECT_CLIENT, USER, Scope.of("read"));
    String form =
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange"
            + "&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token"
            + "&subject_token="
            + subject;
    HttpResponse response =
        server.handleTokenRequest(
            HttpRequest.builder("POST", URI.create("https://as.test/token"))
                .header("content-type", "application/x-www-form-urlencoded")
                .header("authorization", BasicAuth.encode("agent", "s3cret"))
                .body(form)
                .build());
    assertEquals(200, response.status(), response.bodyText());
    Map<String, @Nullable Object> body = Json.parseObject(response.body());
    assertEquals(AT, body.get("issued_token_type"));
    assertFalse(body.containsKey("refresh_token"));
    assertFalse(body.containsKey("id_token"));
    HttpResponse repeated =
        server.handleTokenRequest(
            HttpRequest.builder("POST", URI.create("https://as.test/token"))
                .header("content-type", "application/x-www-form-urlencoded")
                .header("authorization", BasicAuth.encode("agent", "s3cret"))
                .body(form + "&subject_token=" + subject)
                .build());
    assertEquals("invalid_request", Json.parseObject(repeated.body()).get("error"));
  }
}
