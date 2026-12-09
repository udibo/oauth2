package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.http.HttpRequest;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class GrantsTest {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
  static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
  static final App CLIENT = new App("client-1");
  static final Person USER = new Person("u1");

  /** A policy with fixed answers for the tests. */
  static final class Policy implements TokenPolicy<App, Person> {
    ScopeDecision decision = ScopeDecision.accept();
    @Nullable Instant access = NOW.plus(Duration.ofHours(1));
    @Nullable Instant refresh = NOW.plus(Duration.ofDays(14));
    @Nullable Instant family;

    @Override
    public ScopeDecision acceptedScope(App client, @Nullable Person user, @Nullable Scope scope) {
      return decision;
    }

    @Override
    public @Nullable Instant accessTokenExpiresAt(
        App client, @Nullable Person user, @Nullable Scope scope) {
      return access;
    }

    @Override
    public @Nullable Instant refreshTokenExpiresAt(App client, Person user, @Nullable Scope scope) {
      return refresh;
    }

    @Override
    public @Nullable Instant refreshTokenFamilyExpiresAt(
        App client, @Nullable Person user, Instant familyCreatedAt, @Nullable Scope scope) {
      return family;
    }
  }

  /** A generator that records what it was asked. */
  static final class Generator implements TokenGenerator<App, Person> {
    final List<AccessTokenRequest<App, Person>> accessRequests = new ArrayList<>();
    int n;

    @Override
    public Secret generateAccessToken(AccessTokenRequest<App, Person> request) {
      accessRequests.add(request);
      return Secret.of("at-" + n++);
    }

    @Override
    public Secret generateRefreshToken(RefreshTokenRequest<App, Person> request) {
      return Secret.of("rt-" + n++);
    }
  }

  /** Knows client-1 with secret s3cret, public-1 with none, and machine-1 acting as u1. */
  static final class Clients implements ClientService<App, Person> {
    @Override
    public @Nullable App get(String id) {
      return null;
    }

    @Override
    public @Nullable App getAuthenticated(String id, @Nullable String secret) {
      if ((id.equals("client-1") || id.equals("machine-1")) && "s3cret".equals(secret)) {
        return new App(id);
      }
      return id.equals("public-1") && (secret == null || secret.isEmpty()) ? new App(id) : null;
    }

    @Override
    public @Nullable Person getUser(App client) {
      return client.id().equals("machine-1") ? USER : null;
    }
  }

  /** A map-backed store. */
  static final class Store implements TokenStore<App, Person> {
    final Map<String, Token<App, Person>> access = new HashMap<>();
    final Map<String, RefreshToken<App, Person>> refresh = new HashMap<>();
    boolean dropResource;

    @Override
    public @Nullable Token<App, Person> getToken(String accessToken) {
      return access.get(accessToken);
    }

    @Override
    public @Nullable RefreshToken<App, Person> getRefreshToken(String refreshToken) {
      return refresh.get(refreshToken);
    }

    @Override
    public Token<App, Person> save(Token<App, Person> token) {
      Token<App, Person> kept = dropResource ? token.toBuilder().resource(null).build() : token;
      access.put(token.accessToken().expose(), kept);
      return kept;
    }

    @Override
    public RefreshToken<App, Person> saveRefreshToken(RefreshToken<App, Person> token) {
      refresh.put(token.refreshToken().expose(), token);
      save(token.token());
      return token;
    }

    @Override
    public boolean revoke(String value, TokenTypeHint tokenType) {
      return access.remove(value) != null || refresh.remove(value) != null;
    }

    @Override
    public @Nullable RefreshToken<App, Person> getRevokedRefreshToken(String refreshToken) {
      return null;
    }

    @Override
    public boolean revokeFamily(String familyId) {
      return false;
    }

    @Override
    public boolean revokeByUser(String userId) {
      return false;
    }
  }

  static RefreshToken<App, Person> refreshOf(IssuedToken<App, Person> token) {
    if (token instanceof IssuedToken.WithRefresh<App, Person> w) {
      return w.refresh();
    }
    throw new AssertionError("expected a refresh token: " + token);
  }

  @Test
  void parsesScopeOrNothing() {
    assertNull(Grants.parseScope(null));
    assertNull(Grants.parseScope(""));
    assertEquals(Scope.of("read", "write"), Grants.parseScope("read write"));
    assertEquals(
        ErrorCode.Standard.INVALID_SCOPE,
        assertThrows(OAuth2Exception.class, () -> Grants.parseScope("a\"b")).code());
  }

  @Test
  void acceptsScopeByTheDecision() throws Exception {
    Policy policy = new Policy();
    Scope requested = Scope.of("read", "write");
    assertSame(requested, Grants.acceptScope(CLIENT, USER, requested, policy));
    assertNull(Grants.acceptScope(CLIENT, null, null, policy));
    policy.decision = ScopeDecision.grant(Scope.of("read"));
    assertEquals(Scope.of("read"), Grants.acceptScope(CLIENT, USER, requested, policy));
    policy.decision = ScopeDecision.reject();
    OAuth2Exception invalid =
        assertThrows(
            OAuth2Exception.class, () -> Grants.acceptScope(CLIENT, USER, requested, policy));
    assertEquals(ErrorCode.Standard.INVALID_SCOPE, invalid.code());
    assertEquals("invalid scope", invalid.description());
    assertEquals(
        "scope required",
        assertThrows(OAuth2Exception.class, () -> Grants.acceptScope(CLIENT, USER, null, policy))
            .description());
  }

  @Test
  void generatesAnAccessTokenWithoutAUser() throws Exception {
    Generator generator = new Generator();
    IssuedToken<App, Person> token =
        Grants.generateToken(
            new GrantSettings(true, CLOCK),
            new Policy(),
            generator,
            GenerateTokenRequest.<App, Person>builder(CLIENT)
                .scope(Scope.of("read"))
                .authenticationContext(new AuthenticationContext(NOW, "acr", List.of("pwd")))
                .build());
    assertInstanceOf(IssuedToken.Access.class, token);
    assertNull(token.token().user());
    assertNull(token.token().authenticationContext());
    assertEquals(NOW.plus(Duration.ofHours(1)), token.token().accessTokenExpiresAt());
    assertNull(generator.accessRequests.get(0).authenticationContext());
  }

  @Test
  void generatesARefreshTokenForAUserAndHandsTheGeneratorEveryField() throws Exception {
    Generator generator = new Generator();
    AuthenticationContext event = new AuthenticationContext(NOW, null, List.of("pwd"));
    TokenConfirmation key = new TokenConfirmation("thumbprint");
    IssuedToken<App, Person> token =
        Grants.generateToken(
            new GrantSettings(true, CLOCK),
            new Policy(),
            generator,
            GenerateTokenRequest.<App, Person>builder(CLIENT)
                .user(USER)
                .scope(Scope.of("read"))
                .authenticationContext(event)
                .resource("https://api.example.com/")
                .extensions(new TokenRequestBinding(key).extensions())
                .build());
    RefreshToken<App, Person> refresh = refreshOf(token);
    assertNotNull(refresh.familyId());
    assertEquals(NOW, refresh.familyCreatedAt());
    assertEquals(NOW.plus(Duration.ofDays(14)), refresh.refreshTokenExpiresAt());
    assertEquals(event, refresh.token().authenticationContext());
    assertEquals(key, refresh.token().confirmation());
    AccessTokenRequest<App, Person> asked = generator.accessRequests.get(0);
    assertEquals(USER, asked.user());
    assertEquals("https://api.example.com/", asked.resource());
    assertEquals(refresh.token().accessTokenExpiresAt(), asked.expiresAt());
    assertEquals(key, asked.extensions().confirmation());
  }

  @Test
  void issuesNoRefreshTokenWhenOffOrForAnActor() throws Exception {
    Policy policy = new Policy();
    assertInstanceOf(
        IssuedToken.Access.class,
        Grants.generateToken(
            new GrantSettings(false, CLOCK),
            policy,
            new Generator(),
            GenerateTokenRequest.<App, Person>builder(CLIENT).user(USER).build()));
    IssuedToken<App, Person> acted =
        Grants.generateToken(
            new GrantSettings(true, CLOCK),
            policy,
            new Generator(),
            GenerateTokenRequest.<App, Person>builder(CLIENT)
                .user(USER)
                .extensions(new AccessTokenExtensions(new ActorClaim("agent", "agent", null), null))
                .build());
    assertInstanceOf(IssuedToken.Access.class, acted);
    assertNotNull(acted.token().actor());
  }

  @Test
  void clampsExpiriesToTheFamilyCeiling() throws Exception {
    Policy policy = new Policy();
    policy.family = NOW.plus(Duration.ofMinutes(30));
    Generator generator = new Generator();
    IssuedToken<App, Person> token =
        Grants.generateToken(
            new GrantSettings(true, CLOCK),
            policy,
            generator,
            GenerateTokenRequest.<App, Person>builder(CLIENT).user(USER).build());
    RefreshToken<App, Person> refresh = refreshOf(token);
    assertEquals(policy.family, refresh.token().accessTokenExpiresAt());
    assertEquals(policy.family, refresh.refreshTokenExpiresAt());
    assertEquals(policy.family, generator.accessRequests.get(0).expiresAt());

    Instant joined = NOW.plus(Duration.ofMinutes(10));
    policy.access = null;
    policy.refresh = null;
    IssuedToken<App, Person> rotated =
        Grants.generateToken(
            new GrantSettings(true, CLOCK),
            policy,
            new Generator(),
            GenerateTokenRequest.<App, Person>builder(CLIENT)
                .user(USER)
                .familyExpiresAt(joined)
                .build());
    assertEquals(joined, rotated.token().accessTokenExpiresAt());

    IssuedToken<App, Person> accessOnly =
        Grants.generateToken(
            new GrantSettings(false, CLOCK),
            policy,
            new Generator(),
            GenerateTokenRequest.<App, Person>builder(CLIENT).familyExpiresAt(joined).build());
    assertEquals(joined, accessOnly.token().accessTokenExpiresAt());
  }

  @Test
  void capAtFamilyExpiryKeepsEarlierExpiries() {
    Token<App, Person> early =
        Token.<App, Person>builder(Secret.of("a"), CLIENT)
            .accessTokenExpiresAt(NOW.plusSeconds(5))
            .build();
    IssuedToken<App, Person> capped =
        Grants.capAtFamilyExpiry(new IssuedToken.Access<>(early), NOW.plusSeconds(60));
    assertSame(early, capped.token());
    IssuedToken<App, Person> refresh =
        Grants.capAtFamilyExpiry(
            new IssuedToken.WithRefresh<>(
                RefreshToken.of(early, Secret.of("r"))
                    .withRefreshTokenExpiresAt(NOW.plusSeconds(10))),
            NOW.plusSeconds(7));
    assertEquals(NOW.plusSeconds(7), refreshOf(refresh).refreshTokenExpiresAt());
    assertEquals(NOW.plusSeconds(5), refresh.token().accessTokenExpiresAt());
  }

  @Test
  void refusesAUserWithNoIdBeforeMinting() {
    Generator generator = new Generator();
    OAuth2Exception e =
        assertThrows(
            OAuth2Exception.class,
            () ->
                Grants.generateToken(
                    new GrantSettings(true, CLOCK),
                    new Policy(),
                    generator,
                    GenerateTokenRequest.<App, Person>builder(CLIENT)
                        .user(new Person(""))
                        .build()));
    assertEquals(ErrorCode.Standard.SERVER_ERROR, e.code());
    assertEquals(0, generator.n);
  }

  @Test
  void savesEachKindWithItsOwnMethod() throws Exception {
    Store store = new Store();
    Token<App, Person> token = Token.<App, Person>builder(Secret.of("a1"), CLIENT).build();
    Grants.saveIssuedToken(store, new IssuedToken.Access<>(token));
    assertTrue(store.refresh.isEmpty());
    Grants.saveIssuedToken(
        store,
        new IssuedToken.WithRefresh<>(
            RefreshToken.of(
                Token.<App, Person>builder(Secret.of("a2"), CLIENT).user(USER).build(),
                Secret.of("r2"))));
    assertNotNull(store.refresh.get("r2"));
  }

  @Test
  void settlesCodeExchangesByTheOneRule() throws Exception {
    IssuedToken<App, Person> issued =
        new IssuedToken.Access<>(Token.<App, Person>builder(Secret.of("a"), CLIENT).build());
    assertInstanceOf(
        CodeExchangeOutcome.Exchanged.class,
        Grants.<App, Person>settleCodeExchange(() -> new CodeExchangeOutcome.Exchanged<>(issued)));
    assertInstanceOf(
        CodeExchangeOutcome.Claimed.class,
        Grants.<App, Person>settleCodeExchange(CodeExchangeOutcome.Claimed::new));
    OAuth2Exception grant = OAuth2Exception.of(ErrorCode.Standard.INVALID_GRANT, "no");
    assertSame(
        grant,
        assertInstanceOf(
                CodeExchangeOutcome.Refused.class,
                Grants.<App, Person>settleCodeExchange(() -> {
                  throw grant;
                }))
            .error());
    assertInstanceOf(
        CodeExchangeOutcome.Refused.class,
        Grants.<App, Person>settleCodeExchange(() -> new CodeExchangeOutcome.Refused<>(grant)));
    OAuth2Exception server = OAuth2Exception.of(ErrorCode.Standard.SERVER_ERROR, "db");
    assertSame(
        server,
        assertThrows(
            OAuth2Exception.class,
            () ->
                Grants.<App, Person>settleCodeExchange(() -> {
                  throw server;
                })));
    assertSame(
        server,
        assertThrows(
            OAuth2Exception.class,
            () ->
                Grants.<App, Person>settleCodeExchange(
                    () -> new CodeExchangeOutcome.Refused<>(server))));
    IllegalStateException bug = new IllegalStateException();
    assertSame(
        bug,
        assertThrows(
            IllegalStateException.class,
            () ->
                Grants.<App, Person>settleCodeExchange(() -> {
                  throw bug;
                })));
    assertEquals(
        ErrorCode.Standard.SERVER_ERROR,
        assertThrows(
                OAuth2Exception.class, () -> Grants.<App, Person>settleCodeExchange(() -> null))
            .code());
  }

  @Test
  void readsOneResourceIndicator() {
    assertNull(Grants.resourceIndicatorOf(Form.EMPTY));
    assertEquals(
        "https://api.example.com/",
        Grants.resourceIndicatorOf(Form.of("resource", "https://api.example.com/")));
    assertThrows(
        OAuth2Exception.class,
        () -> Grants.resourceIndicatorOf(Form.of("resource", "a:b", "resource", "c:d")));
    assertThrows(
        OAuth2Exception.class, () -> Grants.resourceIndicatorOf(Form.of("resource", "relative")));
  }

  @Test
  void requestValuesHoldWhatTheyWereGiven() throws Exception {
    assertEquals(GrantSettings.of(true).allowRefreshToken(), true);
    assertEquals(AccessTokenExtensions.NONE, TokenRequestBinding.NONE.extensions());
    HttpRequest http = HttpRequest.builder("POST", URI.create("https://a.example/token")).build();
    TokenRequest bare = TokenRequest.of(http, Form.EMPTY);
    bare.prepare(Token.<App, Person>builder(Secret.of("x"), CLIENT).build());
    List<Token<?, ?>> prepared = new ArrayList<>();
    TokenRequest withPrepare = new TokenRequest(http, Form.EMPTY, prepared::add);
    withPrepare.prepare(Token.<App, Person>builder(Secret.of("y"), CLIENT).build());
    assertEquals(1, prepared.size());
    GrantServices<App, Person> services =
        GrantServices.of(new Clients(), new Store(), new Policy(), new Generator());
    assertNotNull(services.clientService());
    assertNotEquals(services.tokenPolicy(), services.tokenGenerator());
  }
}
