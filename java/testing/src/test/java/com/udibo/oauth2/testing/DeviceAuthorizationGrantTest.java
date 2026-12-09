package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AccessTokenRequest;
import com.udibo.oauth2.AuthenticatedClient;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientAuthenticationMethod;
import com.udibo.oauth2.CodeExchangeOutcome;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.DeviceAuthorization;
import com.udibo.oauth2.DeviceAuthorizationGrant;
import com.udibo.oauth2.DeviceAuthorizationGrantServices;
import com.udibo.oauth2.DeviceAuthorizationKey;
import com.udibo.oauth2.DeviceAuthorizationService;
import com.udibo.oauth2.DeviceCodeTokenStore;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.Form;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.RefreshTokenRequest;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.ScopeDecision;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.TokenRequest;
import com.udibo.oauth2.TokenRequestBinding;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.User;
import com.udibo.oauth2.http.HttpRequest;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class DeviceAuthorizationGrantTest {
  record App(String id, Set<GrantType> grants) implements Client {}

  record Person(String id) implements User {}

  private static final App CLIENT = new App("client-1", Set.of(GrantType.Standard.DEVICE_CODE));
  private static final App OTHER = new App("client-2", Set.of(GrantType.Standard.DEVICE_CODE));
  private static final Person USER = new Person("u1");

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryUserService<Person> users = MemoryUserService.create();
  private final MemoryClientService<App, Person> clients = MemoryClientService.create(users);
  private final MemoryDeviceAuthorizationService<App, Person> devices =
      MemoryDeviceAuthorizationService.create(clock, Duration.ofMinutes(30), Duration.ofSeconds(5));
  private final MemoryTokenStore<App, Person> store =
      MemoryTokenStore.create(MemoryAuthorizationCodeService.create(), devices, clock);
  private final DeviceAuthorizationGrant<App, Person> grant =
      DeviceAuthorizationGrant.<App, Person>builder().clock(clock).build();

  /** A policy that answers a scripted decision, or throws, and records what it was asked. */
  private final class Policy implements TokenPolicy<App, Person> {
    private final DefaultTokenPolicy<App, Person> defaults =
        DefaultTokenPolicy.<App, Person>builder().clock(clock).build();
    @Nullable ScopeDecision decision;
    @Nullable Exception failure;
    final List<@Nullable Scope> asked = new ArrayList<>();

    @Override
    public ScopeDecision acceptedScope(App client, @Nullable Person user, @Nullable Scope scope)
        throws Exception {
      asked.add(scope);
      Exception f = failure;
      if (f != null) {
        throw f;
      }
      ScopeDecision d = decision;
      return d == null ? defaults.acceptedScope(client, user, scope) : d;
    }

    @Override
    public @Nullable Instant accessTokenExpiresAt(
        App client, @Nullable Person user, @Nullable Scope scope) {
      return defaults.accessTokenExpiresAt(client, user, scope);
    }

    @Override
    public @Nullable Instant refreshTokenExpiresAt(App client, Person user, @Nullable Scope scope) {
      return defaults.refreshTokenExpiresAt(client, user, scope);
    }

    @Override
    public @Nullable Instant refreshTokenFamilyExpiresAt(
        App client, @Nullable Person user, Instant familyCreatedAt, @Nullable Scope scope) {
      return defaults.refreshTokenFamilyExpiresAt(client, user, familyCreatedAt, scope);
    }
  }

  private final Policy policy = new Policy();

  DeviceAuthorizationGrantTest() throws Exception {
    users.register(USER, "alice", Secret.of("pw"));
    clients.register(CLIENT);
    clients.register(OTHER);
  }

  private DeviceAuthorizationGrantServices<App, Person> services(
      DeviceCodeTokenStore<App, Person> tokens) {
    return DeviceAuthorizationGrantServices.of(
        clients, tokens, policy, TokenGenerator.opaque(), devices);
  }

  private IssuedToken<App, Person> poll(@Nullable String deviceCode) throws Exception {
    return poll(deviceCode, CLIENT, store);
  }

  private IssuedToken<App, Person> poll(
      @Nullable String deviceCode, App client, DeviceCodeTokenStore<App, Person> tokens)
      throws Exception {
    Form body =
        deviceCode == null
            ? Form.of("grant_type", DeviceAuthorizationGrant.GRANT_TYPE)
            : Form.of("grant_type", DeviceAuthorizationGrant.GRANT_TYPE, "device_code", deviceCode);
    return grant.token(
        TokenRequest.of(
            HttpRequest.builder("POST", URI.create("https://as.test/token")).build(), body),
        services(tokens),
        new AuthenticatedClient<>(client, ClientAuthenticationMethod.NONE),
        TokenRequestBinding.NONE);
  }

  private OAuth2Exception refused(String deviceCode) {
    return assertThrows(OAuth2Exception.class, () -> poll(deviceCode));
  }

  private DeviceAuthorization<App, Person> started(@Nullable Scope scope) throws Exception {
    return grant.initiateDeviceAuthorization(CLIENT, devices, scope);
  }

  private DeviceAuthorization<App, Person> approved(@Nullable Scope scope) throws Exception {
    DeviceAuthorization<App, Person> started = started(scope);
    devices.approve(DeviceAuthorizationKey.of(started), USER, null);
    return started;
  }

  private boolean stored(DeviceAuthorization<App, Person> authorization) throws Exception {
    return devices.getByDeviceCode(authorization.deviceCode().expose()) != null;
  }

  @Test
  void describesItself() {
    assertEquals("urn:ietf:params:oauth:grant-type:device_code", grant.grantType());
    assertEquals(DeviceAuthorizationGrantServices.class, grant.servicesType());
    assertTrue(grant.issuesIdToken());
    assertEquals(List.of("device_code"), grant.singletonParameters());
    assertTrue(grant.settings().allowRefreshToken());
  }

  @Test
  void initiateCreatesAndSavesAPendingAuthorization() throws Exception {
    DeviceAuthorization<App, Person> withScope = started(Scope.of("read"));
    assertFalse(withScope.deviceCode().isEmpty());
    assertTrue(withScope.userCode().expose().matches("[B-Z2-9]{4}-[B-Z2-9]{4}"));
    assertEquals(clock.instant().plus(Duration.ofMinutes(30)), withScope.expiresAt());
    assertEquals(Duration.ofSeconds(5), withScope.interval());
    assertEquals(Scope.of("read"), withScope.scope());
    assertFalse(withScope.authorized());
    assertTrue(stored(withScope));
    assertNull(started(null).scope());
  }

  @Test
  void refusesAMissingUnknownOrPlaceholderCode() throws Exception {
    OAuth2Exception missing = assertThrows(OAuth2Exception.class, () -> poll(null));
    assertEquals(ErrorCode.Standard.INVALID_REQUEST, missing.code());
    assertEquals(ErrorCode.Standard.INVALID_GRANT, refused("nope").code());
    assertEquals(ErrorCode.Standard.INVALID_GRANT, refused(Secret.PLACEHOLDER).code());
  }

  @Test
  void refusesAndRevokesAnExpiredCodeAtTheInstantItExpires() throws Exception {
    DeviceAuthorization<App, Person> authorization = approved(null);
    clock.advance(Duration.ofMinutes(30));
    assertEquals(
        ErrorCode.Standard.EXPIRED_TOKEN, refused(authorization.deviceCode().expose()).code());
    assertFalse(stored(authorization));
  }

  @Test
  void answersInvalidGrantToAnotherClientAndLeavesTheRecord() throws Exception {
    DeviceAuthorization<App, Person> live = approved(null);
    OAuth2Exception e =
        assertThrows(OAuth2Exception.class, () -> poll(live.deviceCode().expose(), OTHER, store));
    assertEquals(ErrorCode.Standard.INVALID_GRANT, e.code());
    assertTrue(stored(live));
    clock.advance(Duration.ofHours(1));
    OAuth2Exception expired =
        assertThrows(OAuth2Exception.class, () -> poll(live.deviceCode().expose(), OTHER, store));
    assertEquals(ErrorCode.Standard.INVALID_GRANT, expired.code());
    assertTrue(stored(live), "an expired code owned by another client stays stored");
  }

  @Test
  void pendingPollsRecordThePollAndFastPollsSlowDown() throws Exception {
    DeviceAuthorization<App, Person> authorization = started(null);
    String code = authorization.deviceCode().expose();
    assertEquals(ErrorCode.Standard.AUTHORIZATION_PENDING, refused(code).code());
    DeviceAuthorization<App, Person> polled = devices.getByDeviceCode(code);
    assertNotNull(polled);
    assertEquals(clock.instant(), polled.lastPolled());
    clock.advance(Duration.ofSeconds(2));
    assertEquals(ErrorCode.Standard.SLOW_DOWN, refused(code).code());
    DeviceAuthorization<App, Person> slowed = devices.getByDeviceCode(code);
    assertNotNull(slowed);
    assertEquals(Duration.ofSeconds(10), slowed.interval());
    clock.advance(Duration.ofSeconds(10));
    assertEquals(ErrorCode.Standard.AUTHORIZATION_PENDING, refused(code).code());
  }

  @Test
  void aDeniedRequestAnswersAccessDeniedWith400AndIsRevoked() throws Exception {
    DeviceAuthorization<App, Person> authorization = started(null);
    devices.deny(DeviceAuthorizationKey.of(authorization));
    OAuth2Exception e = refused(authorization.deviceCode().expose());
    assertEquals(ErrorCode.Standard.ACCESS_DENIED, e.code());
    assertEquals(400, e.status());
    assertFalse(stored(authorization));
  }

  @Test
  void issuesOnceForAnApprovedCode() throws Exception {
    DeviceAuthorization<App, Person> authorization = approved(Scope.of("read"));
    IssuedToken<App, Person> issued = poll(authorization.deviceCode().expose());
    assertInstanceOf(IssuedToken.WithRefresh.class, issued);
    assertEquals(Scope.of("read"), issued.token().scope());
    assertEquals(USER, issued.token().user());
    assertNotNull(store.getToken(issued.token().accessToken().expose()));
    assertFalse(stored(authorization), "the claimed code is spent");
    assertEquals(policy.asked, List.of(Scope.of("read")));
    assertEquals(
        ErrorCode.Standard.INVALID_GRANT, refused(authorization.deviceCode().expose()).code());

    DeviceAuthorizationGrant<App, Person> noRefresh =
        DeviceAuthorizationGrant.<App, Person>builder()
            .clock(clock)
            .allowRefreshToken(false)
            .build();
    DeviceAuthorization<App, Person> plain = approved(null);
    IssuedToken<App, Person> access =
        noRefresh.token(
            TokenRequest.of(
                HttpRequest.builder("POST", URI.create("https://as.test/token")).build(),
                Form.of("device_code", plain.deviceCode().expose())),
            services(store),
            new AuthenticatedClient<>(CLIENT, ClientAuthenticationMethod.NONE),
            TokenRequestBinding.NONE);
    assertInstanceOf(IssuedToken.Access.class, access);
    assertNull(access.token().scope());
  }

  @Test
  void issuesOneTokenHoweverManyPollsRace() throws Exception {
    DeviceAuthorization<App, Person> authorization = approved(null);
    int callers = 8;
    List<Thread> threads = new ArrayList<>();
    AtomicInteger issued = new AtomicInteger();
    AtomicInteger invalidGrant = new AtomicInteger();
    for (int i = 0; i < callers; i++) {
      threads.add(
          Thread.ofVirtual()
              .start(() -> {
                try {
                  poll(authorization.deviceCode().expose());
                  issued.incrementAndGet();
                } catch (OAuth2Exception e) {
                  if (e.code() == ErrorCode.Standard.INVALID_GRANT) {
                    invalidGrant.incrementAndGet();
                  }
                } catch (Exception e) {
                  // counted as neither
                }
              }));
    }
    for (Thread t : threads) {
      t.join();
    }
    assertEquals(1, issued.get());
    assertEquals(callers - 1, invalidGrant.get());
  }

  @Test
  void scopePolicyRefusalOrWideningSpendsTheApproval() throws Exception {
    policy.decision = ScopeDecision.reject();
    DeviceAuthorization<App, Person> rejected = approved(Scope.of("read"));
    assertEquals(ErrorCode.Standard.INVALID_SCOPE, refused(rejected.deviceCode().expose()).code());
    assertFalse(stored(rejected));

    policy.decision = ScopeDecision.grant(Scope.of("read", "write"));
    DeviceAuthorization<App, Person> widened = approved(Scope.of("read"));
    assertEquals(ErrorCode.Standard.INVALID_SCOPE, refused(widened.deviceCode().expose()).code());
    assertFalse(stored(widened));

    policy.decision = ScopeDecision.grant(Scope.of("read"));
    DeviceAuthorization<App, Person> unscoped = approved(null);
    assertEquals(ErrorCode.Standard.INVALID_SCOPE, refused(unscoped.deviceCode().expose()).code());
    assertFalse(stored(unscoped));
  }

  @Test
  void scopePolicyNarrowingOrEqualIssuesThatScope() throws Exception {
    policy.decision = ScopeDecision.grant(Scope.of("read"));
    DeviceAuthorization<App, Person> narrowed = approved(Scope.of("read", "write"));
    assertEquals(Scope.of("read"), poll(narrowed.deviceCode().expose()).token().scope());
    policy.decision = ScopeDecision.grant(Scope.of("read"));
    DeviceAuthorization<App, Person> equal = approved(Scope.of("read"));
    assertEquals(Scope.of("read"), poll(equal.deviceCode().expose()).token().scope());
  }

  @Test
  void aFailingPolicyKeepsTheApprovalAndRecordsThePoll() throws Exception {
    DeviceAuthorization<App, Person> authorization = approved(Scope.of("read"));
    String code = authorization.deviceCode().expose();
    IllegalStateException down = new IllegalStateException("policy down");
    policy.failure = down;
    assertSame(down, assertThrows(IllegalStateException.class, () -> poll(code)));
    assertTrue(stored(authorization));
    policy.failure = null;
    assertEquals(ErrorCode.Standard.SLOW_DOWN, refused(code).code());
    clock.advance(Duration.ofSeconds(10));
    assertNotNull(poll(code));
  }

  @Test
  void aServerErrorFromThePolicyAlsoKeepsTheApproval() throws Exception {
    DeviceAuthorization<App, Person> authorization = approved(null);
    policy.failure = OAuth2Exception.of(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, "busy");
    assertEquals(
        ErrorCode.Standard.TEMPORARILY_UNAVAILABLE,
        refused(authorization.deviceCode().expose()).code());
    assertTrue(stored(authorization));
  }

  /** A token store whose exchange answers a scripted result or failure. */
  private final class Scripted implements DeviceCodeTokenStore<App, Person> {
    @Nullable Exception failure;
    @Nullable CodeExchangeOutcome<App, Person> answer;

    @Override
    public CodeExchangeOutcome<App, Person> exchangeDeviceCode(
        String deviceCode,
        DeviceAuthorization<App, Person> authorization,
        IssuedToken<App, Person> token)
        throws Exception {
      Exception f = failure;
      if (f != null) {
        throw f;
      }
      CodeExchangeOutcome<App, Person> a = answer;
      return a != null ? a : store.exchangeDeviceCode(deviceCode, authorization, token);
    }

    @Override
    public @Nullable Token<App, Person> getToken(String accessToken) {
      return store.getToken(accessToken);
    }

    @Override
    public @Nullable RefreshToken<App, Person> getRefreshToken(String refreshToken) {
      return store.getRefreshToken(refreshToken);
    }

    @Override
    public @Nullable RefreshToken<App, Person> getRevokedRefreshToken(String refreshToken) {
      return store.getRevokedRefreshToken(refreshToken);
    }

    @Override
    public Token<App, Person> save(Token<App, Person> token) {
      return store.save(token);
    }

    @Override
    public RefreshToken<App, Person> saveRefreshToken(RefreshToken<App, Person> token) {
      return store.saveRefreshToken(token);
    }

    @Override
    public boolean revoke(String value, TokenTypeHint tokenType) {
      return store.revoke(value, tokenType);
    }

    @Override
    public boolean revokeFamily(String familyId) {
      return store.revokeFamily(familyId);
    }

    @Override
    public boolean revokeByUser(String userId) {
      return store.revokeByUser(userId);
    }
  }

  @Test
  void aFailedExchangeKeepsTheApprovalAndCountsAsAPoll() throws Exception {
    Scripted scripted = new Scripted();
    DeviceAuthorization<App, Person> authorization = approved(null);
    String code = authorization.deviceCode().expose();
    scripted.failure = new IllegalStateException("connection lost");
    assertThrows(IllegalStateException.class, () -> poll(code, CLIENT, scripted));
    assertTrue(stored(authorization));
    scripted.failure = null;
    OAuth2Exception slow = assertThrows(OAuth2Exception.class, () -> poll(code, CLIENT, scripted));
    assertEquals(ErrorCode.Standard.SLOW_DOWN, slow.code());
    clock.advance(Duration.ofSeconds(10));
    assertNotNull(poll(code, CLIENT, scripted));
  }

  @Test
  void aRefusedExchangeSpendsTheApprovalAndAnswersTheStoresError() throws Exception {
    Scripted scripted = new Scripted();
    DeviceAuthorization<App, Person> authorization = approved(null);
    OAuth2Exception refusal = OAuth2Exception.of(ErrorCode.Standard.INVALID_SCOPE, "no");
    scripted.answer = new CodeExchangeOutcome.Refused<>(refusal);
    assertSame(
        refusal,
        assertThrows(
            OAuth2Exception.class,
            () -> poll(authorization.deviceCode().expose(), CLIENT, scripted)));
    assertFalse(stored(authorization));

    DeviceAuthorization<App, Person> claimed = approved(null);
    scripted.answer = new CodeExchangeOutcome.Claimed<>();
    OAuth2Exception e =
        assertThrows(
            OAuth2Exception.class, () -> poll(claimed.deviceCode().expose(), CLIENT, scripted));
    assertEquals(ErrorCode.Standard.INVALID_GRANT, e.code());
    assertEquals("device_code already used", e.description());
    assertTrue(stored(claimed), "a claimed answer spends nothing");
  }

  /** A device store that fails on demand, and answers the rest from the memory store. */
  private static final class Flaky implements DeviceAuthorizationService<App, Person> {
    private final MemoryDeviceAuthorizationService<App, Person> backing;
    boolean failPollWrite;
    boolean consumeOnPollWrite;
    boolean failLookupAfterPollWrite;
    boolean failRevoke;
    private boolean pollWriteFailed;

    Flaky(MemoryDeviceAuthorizationService<App, Person> backing) {
      this.backing = backing;
    }

    @Override
    public Duration interval() {
      return backing.interval();
    }

    @Override
    public DeviceAuthorization<App, Person> save(DeviceAuthorization<App, Person> a) {
      return backing.save(a);
    }

    @Override
    public @Nullable DeviceAuthorization<App, Person> getByDeviceCode(String deviceCode) {
      if (pollWriteFailed && failLookupAfterPollWrite) {
        throw new IllegalStateException("store down on recheck");
      }
      return backing.getByDeviceCode(deviceCode);
    }

    @Override
    public @Nullable DeviceAuthorization<App, Person> getByUserCode(String userCode) {
      return backing.getByUserCode(userCode);
    }

    @Override
    public DeviceAuthorization<App, Person> approve(
        DeviceAuthorizationKey key, Person user, @Nullable Scope scope) {
      return backing.approve(key, user, scope);
    }

    @Override
    public DeviceAuthorization<App, Person> deny(DeviceAuthorizationKey key) {
      return backing.deny(key);
    }

    @Override
    public DeviceAuthorization<App, Person> updateLastPolled(
        DeviceAuthorizationKey key, Duration interval) {
      if (consumeOnPollWrite) {
        backing.revoke(key);
      }
      if (failPollWrite) {
        pollWriteFailed = true;
        throw new IllegalStateException("poll write failed");
      }
      return backing.updateLastPolled(key, interval);
    }

    @Override
    public boolean revoke(DeviceAuthorizationKey key) {
      if (failRevoke) {
        throw new IllegalStateException("revoke failed");
      }
      return backing.revoke(key);
    }
  }

  private IssuedToken<App, Person> pollThrough(Flaky flaky, String deviceCode) throws Exception {
    return grant.token(
        TokenRequest.of(
            HttpRequest.builder("POST", URI.create("https://as.test/token")).build(),
            Form.of("device_code", deviceCode)),
        DeviceAuthorizationGrantServices.of(clients, store, policy, TokenGenerator.opaque(), flaky),
        new AuthenticatedClient<>(CLIENT, ClientAuthenticationMethod.NONE),
        TokenRequestBinding.NONE);
  }

  @Test
  void aPollWriteForAConsumedCodeAnswersInvalidGrant() throws Exception {
    Flaky flaky = new Flaky(devices);
    String code = started(null).deviceCode().expose();
    flaky.failPollWrite = true;
    flaky.consumeOnPollWrite = true;
    OAuth2Exception e = assertThrows(OAuth2Exception.class, () -> pollThrough(flaky, code));
    assertEquals(ErrorCode.Standard.INVALID_GRANT, e.code());
  }

  @Test
  void aThrottledPollWriteForAConsumedCodeAnswersInvalidGrant() throws Exception {
    Flaky flaky = new Flaky(devices);
    String code = started(null).deviceCode().expose();
    assertThrows(OAuth2Exception.class, () -> pollThrough(flaky, code));
    flaky.failPollWrite = true;
    flaky.consumeOnPollWrite = true;
    OAuth2Exception e = assertThrows(OAuth2Exception.class, () -> pollThrough(flaky, code));
    assertEquals(ErrorCode.Standard.INVALID_GRANT, e.code());
  }

  @Test
  void aPollWriteFailureForAStoredCodeIsRethrown() throws Exception {
    Flaky flaky = new Flaky(devices);
    String code = started(null).deviceCode().expose();
    flaky.failPollWrite = true;
    IllegalStateException e =
        assertThrows(IllegalStateException.class, () -> pollThrough(flaky, code));
    assertEquals("poll write failed", e.getMessage());
  }

  @Test
  void theWriteFailureWinsOverTheRecheckFailure() throws Exception {
    Flaky flaky = new Flaky(devices);
    String code = started(null).deviceCode().expose();
    flaky.failPollWrite = true;
    flaky.failLookupAfterPollWrite = true;
    IllegalStateException e =
        assertThrows(IllegalStateException.class, () -> pollThrough(flaky, code));
    assertEquals("poll write failed", e.getMessage());
    assertEquals(1, e.getSuppressed().length);
  }

  @Test
  void aRefusalStillAnswersWhenSpendingTheApprovalFails() throws Exception {
    Flaky flaky = new Flaky(devices);
    DeviceAuthorization<App, Person> authorization = approved(null);
    flaky.failRevoke = true;
    OAuth2Exception refusal = OAuth2Exception.of(ErrorCode.Standard.INVALID_SCOPE, "no");
    DeviceCodeTokenStore<App, Person> refusing = new Scripted();
    ((Scripted) refusing).answer = new CodeExchangeOutcome.Refused<>(refusal);
    OAuth2Exception e =
        assertThrows(
            OAuth2Exception.class,
            () ->
                grant.token(
                    TokenRequest.of(
                        HttpRequest.builder("POST", URI.create("https://as.test/token")).build(),
                        Form.of("device_code", authorization.deviceCode().expose())),
                    DeviceAuthorizationGrantServices.of(
                        clients, refusing, policy, TokenGenerator.opaque(), flaky),
                    new AuthenticatedClient<>(CLIENT, ClientAuthenticationMethod.NONE),
                    TokenRequestBinding.NONE));
    assertSame(refusal, e);
  }

  @Test
  void aTokenThatCannotBeGeneratedSpendsTheApproval() throws Exception {
    DeviceAuthorization<App, Person> authorization = approved(null);
    TokenGenerator<App, Person> broken =
        new TokenGenerator<>() {
          @Override
          public Secret generateAccessToken(AccessTokenRequest<App, Person> request) {
            throw new IllegalStateException("no entropy");
          }

          @Override
          public Secret generateRefreshToken(RefreshTokenRequest<App, Person> request) {
            throw new IllegalStateException("no entropy");
          }
        };
    assertThrows(
        IllegalStateException.class,
        () ->
            grant.token(
                TokenRequest.of(
                    HttpRequest.builder("POST", URI.create("https://as.test/token")).build(),
                    Form.of("device_code", authorization.deviceCode().expose())),
                DeviceAuthorizationGrantServices.of(clients, store, policy, broken, devices),
                new AuthenticatedClient<>(CLIENT, ClientAuthenticationMethod.NONE),
                TokenRequestBinding.NONE));
    assertFalse(stored(authorization));
  }

  @Test
  void theMemoryStoreNeedsADeviceService() {
    MemoryTokenStore<App, Person> codesOnly =
        MemoryTokenStore.create(MemoryAuthorizationCodeService.create(), clock);
    OAuth2Exception e =
        assertThrows(
            OAuth2Exception.class,
            () ->
                codesOnly.exchangeDeviceCode(
                    "x",
                    DeviceAuthorization.<App, Person>builder(
                            Secret.of("x"),
                            Secret.of("y"),
                            clock.instant(),
                            CLIENT,
                            Duration.ofSeconds(5))
                        .build(),
                    new IssuedToken.Access<>(
                        Token.<App, Person>builder(Secret.of("at"), CLIENT).build())));
    assertEquals(ErrorCode.Standard.SERVER_ERROR, e.code());
  }
}
