package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AuthenticatedClient;
import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientAuthenticationMethod;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.Form;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.RefreshTokenGrant;
import com.udibo.oauth2.RefreshTokenGrantServices;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenConfirmation;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenRequest;
import com.udibo.oauth2.TokenRequestBinding;
import com.udibo.oauth2.TokenReuseEvent;
import com.udibo.oauth2.User;
import com.udibo.oauth2.http.HttpRequest;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class RefreshTokenGrantTest {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  private static final App CLIENT = new App("client-1");
  private static final Person USER = new Person("u1");

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryUserService<Person> users = MemoryUserService.create();
  private final MemoryClientService<App, Person> clients = MemoryClientService.create(users);
  private final MemoryTokenStore<App, Person> store =
      MemoryTokenStore.create(
          MemoryAuthorizationCodeService.create(clock, Duration.ofMinutes(10)), clock);
  private final List<TokenReuseEvent<App, Person>> reuse = new ArrayList<>();

  RefreshTokenGrantTest() throws Exception {
    users.register(USER, "user1", Secret.of("pw"));
    clients.register(CLIENT, Secret.of("s3cret"), USER.id());
    clients.register(new App("public-1"));
  }

  private RefreshTokenGrantServices<App, Person> services(Duration familyCap) {
    return RefreshTokenGrantServices.of(
        clients,
        store,
        DefaultTokenPolicy.<App, Person>builder()
            .clock(clock)
            .refreshTokenLifetime(
                familyCap.compareTo(Duration.ofDays(14)) < 0 ? familyCap : Duration.ofDays(14))
            .refreshTokenMaxLifetime(familyCap)
            .build(),
        TokenGenerator.opaque());
  }

  private RefreshTokenGrantServices<App, Person> services() {
    return services(Duration.ofDays(30));
  }

  private RefreshTokenGrant.Builder<App, Person> builder() {
    return RefreshTokenGrant.<App, Person>builder().clock(clock).onTokenReuse(reuse::add);
  }

  private RefreshToken<App, Person> saved(Token.Builder<App, Person> token) {
    RefreshToken<App, Person> refresh =
        RefreshToken.of(token.build(), Secret.of("rt-" + System.nanoTime()))
            .withRefreshTokenExpiresAt(clock.instant().plus(Duration.ofDays(1)))
            .withFamily("family-" + System.nanoTime(), clock.instant());
    return store.saveRefreshToken(refresh);
  }

  private RefreshToken<App, Person> saved() {
    return saved(
        Token.<App, Person>builder(Secret.of("at-" + System.nanoTime()), CLIENT)
            .user(USER)
            .scope(Scope.of("read", "write")));
  }

  private static TokenRequest request(String refreshToken, String... more) {
    List<String> pairs = new ArrayList<>(List.of("grant_type", "refresh_token"));
    if (refreshToken != null) {
      pairs.add("refresh_token");
      pairs.add(refreshToken);
    }
    pairs.addAll(List.of(more));
    return TokenRequest.of(
        HttpRequest.builder("POST", URI.create("https://as.test/token"))
            .header("authorization", BasicAuth.encode("client-1", "s3cret"))
            .build(),
        Form.of(pairs.toArray(String[]::new)));
  }

  private IssuedToken<App, Person> refresh(
      RefreshTokenGrant<App, Person> grant, TokenRequest request) throws Exception {
    return grant.token(
        request,
        services(),
        new AuthenticatedClient<>(CLIENT, ClientAuthenticationMethod.CLIENT_SECRET_BASIC),
        TokenRequestBinding.NONE);
  }

  private static ErrorCode.Standard code(org.junit.jupiter.api.function.Executable call) {
    return assertThrows(OAuth2Exception.class, call).code();
  }

  private static RefreshToken<App, Person> refreshOf(IssuedToken<App, Person> token) {
    return ((IssuedToken.WithRefresh<App, Person>) token).refresh();
  }

  @Test
  void describesItselfAndAuthenticatesTheClient() throws Exception {
    RefreshTokenGrant<App, Person> grant = builder().build();
    assertEquals("refresh_token", grant.grantType());
    assertTrue(grant.issuesIdToken());
    assertEquals(List.of("refresh_token", "scope"), grant.singletonParameters());
    assertTrue(grant.settings().allowRefreshToken());
    assertEquals(CLIENT, grant.authenticateClient(request("x"), services()).client());
    assertThrows(
        IllegalArgumentException.class, () -> builder().replayGrace(Duration.ofSeconds(-1)));
  }

  @Test
  void rotatesWithinTheFamilyAndKeepsTheParentsEvent() throws Exception {
    RefreshToken<App, Person> parent = saved();
    RefreshToken<App, Person> next =
        refreshOf(refresh(builder().build(), request(parent.refreshToken().expose())));
    assertEquals(parent.familyId(), next.familyId());
    assertEquals(parent.familyCreatedAt(), next.familyCreatedAt());
    assertNotEquals(parent.refreshToken().expose(), next.refreshToken().expose());
    assertEquals(Scope.of("read", "write"), next.token().scope());
    assertNull(store.getRefreshToken(parent.refreshToken().expose()));
    assertNotNull(store.getRefreshToken(next.refreshToken().expose()));
  }

  @Test
  void narrowsButNeverWidensTheScope() throws Exception {
    RefreshTokenGrant<App, Person> grant = builder().build();
    RefreshToken<App, Person> parent = saved();
    RefreshToken<App, Person> narrow =
        refreshOf(refresh(grant, request(parent.refreshToken().expose(), "scope", "read")));
    assertEquals(Scope.of("read"), narrow.token().scope());
    assertEquals(parent.token().scope(), narrow.refreshScope());
    assertEquals(
        parent.token().scope(),
        refresh(grant, request(narrow.refreshToken().expose())).token().scope());
    RefreshToken<App, Person> other = saved();
    assertEquals(
        ErrorCode.Standard.INVALID_SCOPE,
        code(() -> refresh(grant, request(other.refreshToken().expose(), "scope", "admin"))));
    RefreshToken<App, Person> unscoped =
        saved(Token.<App, Person>builder(Secret.of("at-u"), CLIENT).user(USER));
    assertEquals(
        ErrorCode.Standard.INVALID_SCOPE,
        code(() -> refresh(grant, request(unscoped.refreshToken().expose(), "scope", "read"))));
  }

  @Test
  void refusesMissingUnknownExpiredAndForeignTokens() throws Exception {
    RefreshTokenGrant<App, Person> grant = builder().build();
    assertEquals(ErrorCode.Standard.INVALID_REQUEST, code(() -> refresh(grant, request(null))));
    assertEquals(
        ErrorCode.Standard.INVALID_GRANT, code(() -> refresh(grant, request(Secret.PLACEHOLDER))));
    assertEquals(ErrorCode.Standard.INVALID_GRANT, code(() -> refresh(grant, request("unknown"))));
    RefreshToken<App, Person> expiring = saved();
    clock.advance(Duration.ofDays(2));
    assertEquals(
        ErrorCode.Standard.INVALID_GRANT,
        code(() -> refresh(grant, request(expiring.refreshToken().expose()))));
    RefreshToken<App, Person> foreign =
        saved(Token.<App, Person>builder(Secret.of("at-f"), new App("public-1")).user(USER));
    assertEquals(
        ErrorCode.Standard.INVALID_GRANT,
        code(() -> refresh(grant, request(foreign.refreshToken().expose()))));
    assertTrue(reuse.isEmpty());
  }

  @Test
  void refusesARotationPastTheFamilyCap() throws Exception {
    RefreshToken<App, Person> parent = saved();
    clock.advance(Duration.ofHours(2));
    RefreshTokenGrant<App, Person> grant = builder().build();
    OAuth2Exception e =
        assertThrows(
            OAuth2Exception.class,
            () ->
                grant.token(
                    request(parent.refreshToken().expose()),
                    services(Duration.ofHours(1)),
                    new AuthenticatedClient<>(
                        CLIENT, ClientAuthenticationMethod.CLIENT_SECRET_BASIC),
                    TokenRequestBinding.NONE));
    assertEquals(ErrorCode.Standard.INVALID_GRANT, e.code());
    assertEquals("refresh_token family expired", e.description());
  }

  @Test
  void revokesTheFamilyOnReplayAndReportsIt() throws Exception {
    RefreshTokenGrant<App, Person> grant = builder().build();
    RefreshToken<App, Person> parent = saved();
    RefreshToken<App, Person> next =
        refreshOf(refresh(grant, request(parent.refreshToken().expose())));
    assertEquals(
        ErrorCode.Standard.INVALID_GRANT,
        code(() -> refresh(grant, request(parent.refreshToken().expose()))));
    assertEquals(1, reuse.size());
    assertEquals(parent.familyId(), reuse.get(0).familyId());
    assertTrue(reuse.get(0).familyRevoked());
    assertNull(store.getRefreshToken(next.refreshToken().expose()));
  }

  @Test
  void aFailingReuseHookDoesNotChangeTheAnswer() throws Exception {
    RefreshTokenGrant<App, Person> grant =
        RefreshTokenGrant.<App, Person>builder()
            .clock(clock)
            .onTokenReuse(event -> {
              throw new IllegalStateException("hook failed");
            })
            .build();
    RefreshToken<App, Person> parent = saved();
    refresh(grant, request(parent.refreshToken().expose()));
    assertEquals(
        ErrorCode.Standard.INVALID_GRANT,
        code(() -> refresh(grant, request(parent.refreshToken().expose()))));
  }

  @Test
  void aReplayInsideTheGraceKeepsTheFamily() throws Exception {
    RefreshTokenGrant<App, Person> grant = builder().replayGrace(Duration.ofSeconds(10)).build();
    RefreshToken<App, Person> parent = saved();
    RefreshToken<App, Person> next =
        refreshOf(refresh(grant, request(parent.refreshToken().expose())));
    clock.advance(Duration.ofSeconds(5));
    assertEquals(
        ErrorCode.Standard.INVALID_GRANT,
        code(() -> refresh(grant, request(parent.refreshToken().expose()))));
    assertTrue(reuse.isEmpty());
    assertNotNull(store.getRefreshToken(next.refreshToken().expose()));
    clock.advance(Duration.ofSeconds(10));
    code(() -> refresh(grant, request(parent.refreshToken().expose())));
    assertEquals(1, reuse.size());
  }

  @Test
  void anotherClientsReplayDoesNotRevokeTheFamily() throws Exception {
    RefreshTokenGrant<App, Person> grant = builder().build();
    RefreshToken<App, Person> parent = saved();
    RefreshToken<App, Person> next =
        refreshOf(refresh(grant, request(parent.refreshToken().expose())));
    code(() ->
        grant.token(
            request(parent.refreshToken().expose()),
            services(),
            new AuthenticatedClient<>(new App("public-1"), ClientAuthenticationMethod.NONE),
            TokenRequestBinding.NONE));
    assertTrue(reuse.isEmpty());
    assertNotNull(store.getRefreshToken(next.refreshToken().expose()));
  }

  @Test
  void aPublicClientMustProveTheBoundDpopKey() throws Exception {
    RefreshTokenGrant<App, Person> grant = builder().build();
    TokenConfirmation key = new TokenConfirmation("thumb");
    App pub = new App("public-1");
    RefreshToken<App, Person> bound =
        saved(Token.<App, Person>builder(Secret.of("at-b"), pub).user(USER).confirmation(key));
    AuthenticatedClient<App> none = new AuthenticatedClient<>(pub, ClientAuthenticationMethod.NONE);
    assertEquals(
        ErrorCode.Standard.INVALID_GRANT,
        code(() ->
            grant.token(
                request(bound.refreshToken().expose()),
                services(),
                none,
                TokenRequestBinding.NONE)));
    assertEquals(
        ErrorCode.Standard.INVALID_GRANT,
        code(() ->
            grant.token(
                request(bound.refreshToken().expose()),
                services(),
                none,
                new TokenRequestBinding(new TokenConfirmation("other")))));
    IssuedToken<App, Person> next =
        grant.token(
            request(bound.refreshToken().expose()), services(), none, new TokenRequestBinding(key));
    assertEquals(key, next.token().confirmation());
  }

  @Test
  void carriesOrRefusesTheResourceByTheSetting() throws Exception {
    RefreshToken<App, Person> bound =
        saved(
            Token.<App, Person>builder(Secret.of("at-r"), CLIENT)
                .user(USER)
                .resource("https://api.example.com/"));
    assertEquals(
        ErrorCode.Standard.INVALID_TARGET,
        code(() -> refresh(builder().build(), request(bound.refreshToken().expose()))));
    RefreshTokenGrant<App, Person> grant = builder().resourceIndicators(true).build();
    assertEquals(
        ErrorCode.Standard.INVALID_TARGET,
        code(() ->
            refresh(
                grant,
                request(bound.refreshToken().expose(), "resource", "https://other.example.com/"))));
    IssuedToken<App, Person> next =
        refresh(
            grant, request(bound.refreshToken().expose(), "resource", "https://api.example.com/"));
    assertEquals("https://api.example.com/", next.token().resource());
    IssuedToken<App, Person> unbound = refresh(grant, request(saved().refreshToken().expose()));
    assertNull(unbound.token().resource());
    assertFalse(reuse.iterator().hasNext());
  }
}
