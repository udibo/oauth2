package com.udibo.oauth2.testing.contract;

import static com.udibo.oauth2.testing.contract.AuthRequestFixtures.accessOf;
import static com.udibo.oauth2.testing.contract.AuthRequestFixtures.live;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.abort;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.CodeExchangeOutcome;
import com.udibo.oauth2.DeviceAuthorization;
import com.udibo.oauth2.DeviceAuthorizationKey;
import com.udibo.oauth2.DeviceAuthorizationService;
import com.udibo.oauth2.DeviceCodeTokenStore;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.contract.HoldPoint.Hold;
import com.udibo.oauth2.testing.contract.HoldPoint.Outcome;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code device-code-exchange} contract suite ({@code
 * conformance/contracts/device-code-exchange.yaml}): the atomic redemption of an approved device
 * authorization by {@link DeviceCodeTokenStore#exchangeDeviceCode} under concurrent callers. Each
 * case asserts the end state: the live tokens and whether the authorization can still be claimed.
 *
 * <p>The store under test calls {@link DeviceCodeExchangeBarriers#afterClaim()} inside {@code
 * exchangeDeviceCode}, between its claim and its insert, so the suite can hold an exchange there.
 * Only a store whose exchange never yields between them, such as {@code MemoryTokenStore} paired
 * with its device store, answers {@code false} from {@link #exchangeAwaitsBarrier()}; the held
 * cases are then skipped.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 * @param <TStore> the store type
 */
public interface DeviceCodeExchangeContract<
    TClient extends Client,
    TUser extends User,
    TStore extends DeviceCodeTokenStore<TClient, TUser>> {
  /** Concurrent callers in the race cases. */
  int CONCURRENT_CALLERS = 8;

  /**
   * Fresh services for one case, the token store calling {@code barriers.afterClaim()} between its
   * claim and its insert.
   *
   * @param barriers the suite's barrier
   * @return the device store and the token store under test
   * @throws Exception when they cannot be built
   */
  DeviceCodeExchangeContractServices<TClient, TUser, TStore> newServices(
      DeviceCodeExchangeBarriers barriers) throws Exception;

  /**
   * The client that starts each authorization.
   *
   * @return the client
   */
  TClient client();

  /**
   * The user who approves each authorization.
   *
   * @return the user
   */
  TUser user();

  /**
   * Whether {@code exchangeDeviceCode} calls the barrier. {@code true} by default.
   *
   * @return whether exchanges can be held
   */
  default boolean exchangeAwaitsBarrier() {
    return true;
  }

  /**
   * How long the suite lets a call run against a held exchange before releasing it. 100
   * milliseconds by default; raise it well above the latency of a store backed by a remote
   * database.
   *
   * @return the wait
   */
  default Duration blockedAfter() {
    return Duration.ofMillis(100);
  }

  /**
   * The clock the suite builds its fixture times from. The system clock by default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  /**
   * For a durable store several processes share: new services onto the backing store {@code
   * services} set up, each with its own connection. {@code null} by default.
   *
   * @param services the services from {@link #newServices}
   * @return a new handle, or {@code null}
   * @throws Exception when it cannot be opened
   */
  default @Nullable DeviceCodeExchangeContractServices<TClient, TUser, TStore> openHandle(
      DeviceCodeExchangeContractServices<TClient, TUser, TStore> services) throws Exception {
    return null;
  }

  /**
   * Closes a handle {@link #openHandle} opened. Does nothing by default.
   *
   * @param handle the handle
   * @throws Exception when it cannot be closed
   */
  default void closeHandle(DeviceCodeExchangeContractServices<TClient, TUser, TStore> handle)
      throws Exception {}

  /**
   * A token built from {@code token} that the store cannot persist, for example one whose client's
   * {@code id()} throws when the store reads it. {@code null} by default, which aborts the
   * persistence-failure case as not covered.
   *
   * @param token a valid token
   * @return the unpersistable token, or {@code null}
   */
  default @Nullable Token<TClient, TUser> unpersistable(Token<TClient, TUser> token) {
    return null;
  }

  private DeviceAuthorization<TClient, TUser> approved(
      DeviceAuthorizationService<TClient, TUser> store) throws Exception {
    DeviceAuthorization<TClient, TUser> authorization =
        store.save(
            DeviceAuthorization.<TClient, TUser>builder(
                    Secret.of(store.generateDeviceCode(client(), null)),
                    Secret.of(store.generateUserCode(client(), null)),
                    store.expiresAt(client(), null),
                    client(),
                    store.interval())
                .build());
    DeviceAuthorization<TClient, TUser> byUserCode =
        store.getByUserCode(authorization.userCode().expose());
    assertNotNull(byUserCode, "getByUserCode should resolve what was saved");
    store.approve(DeviceAuthorizationKey.of(byUserCode), user(), null);
    DeviceAuthorization<TClient, TUser> byDeviceCode =
        store.getByDeviceCode(authorization.deviceCode().expose());
    assertNotNull(byDeviceCode, "getByDeviceCode should resolve what was saved");
    return byDeviceCode.toBuilder().userCode(authorization.userCode()).build();
  }

  private Token<TClient, TUser> tokenFor() {
    return Token.<TClient, TUser>builder(Secret.of(UUID.randomUUID().toString()), client())
        .user(user())
        .accessTokenExpiresAt(clock().instant().plusSeconds(60))
        .build();
  }

  /** Exchanges and answers the saved token, or {@code null} when the code was claimed. */
  private static <TClient extends Client, TUser extends User>
      @Nullable Token<TClient, TUser> exchange(
          DeviceCodeTokenStore<TClient, TUser> store,
          DeviceAuthorization<TClient, TUser> authorization,
          Token<TClient, TUser> token)
          throws Exception {
    CodeExchangeOutcome<TClient, TUser> outcome =
        store.exchangeDeviceCode(
            authorization.deviceCode().expose(), authorization, new IssuedToken.Access<>(token));
    return switch (outcome) {
      case CodeExchangeOutcome.Exchanged<TClient, TUser> e -> e.token().token();
      case CodeExchangeOutcome.Claimed<TClient, TUser> c -> null;
      case CodeExchangeOutcome.Refused<TClient, TUser> r ->
          throw new AssertionError(
              "exchangeDeviceCode refused a token the suite expects it to save: "
                  + r.error().description());
    };
  }

  private static boolean claimable(
      DeviceAuthorizationService<?, ?> devices, DeviceAuthorization<?, ?> authorization)
      throws Exception {
    return devices.getByDeviceCode(authorization.deviceCode().expose()) != null;
  }

  private static String unheld() {
    return "exchangeDeviceCode settled without calling barriers.afterClaim(); wire the barrier in"
        + " between its claim and its insert, or, only if it never yields between them, answer"
        + " false from exchangeAwaitsBarrier()";
  }

  /**
   * Claims the authorization by both codes and saves its token in one call.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "claims the authorization by both codes and saves its token in one call"
          + " [contract:device-code-exchange/claims-authorization-both-codes-saves]")
  default void claimsByBothCodesAndSaves() throws Exception {
    DeviceCodeExchangeContractServices<TClient, TUser, TStore> services =
        newServices(new HoldPoint());
    DeviceAuthorizationService<TClient, TUser> devices = services.deviceAuthorizationService();
    TStore store = services.tokenService();
    DeviceAuthorization<TClient, TUser> authorization = approved(devices);
    Token<TClient, TUser> token = tokenFor();
    assertEquals(token.accessToken().expose(), accessOf(exchange(store, authorization, token)));
    assertEquals(List.of(token.accessToken().expose()), live(store, List.of(token)));
    assertNull(
        devices.getByDeviceCode(authorization.deviceCode().expose()),
        "an exchanged device code must be spent");
    assertNull(
        devices.getByUserCode(authorization.userCode().expose()),
        "an exchanged authorization must not resolve by its user code");
    assertFalse(devices.revoke(DeviceAuthorizationKey.of(authorization)));
  }

  /**
   * Refuses an authorization that was already claimed, persisting nothing.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refuses an authorization that was already claimed, persisting nothing"
          + " [contract:device-code-exchange/refuses-authorization-was-already-claimed]")
  default void refusesAClaimedAuthorization() throws Exception {
    DeviceCodeExchangeContractServices<TClient, TUser, TStore> services =
        newServices(new HoldPoint());
    DeviceAuthorizationService<TClient, TUser> devices = services.deviceAuthorizationService();
    TStore store = services.tokenService();
    DeviceAuthorization<TClient, TUser> authorization = approved(devices);
    assertTrue(devices.revoke(DeviceAuthorizationKey.of(authorization)));
    Token<TClient, TUser> token = tokenFor();
    assertInstanceOf(
        CodeExchangeOutcome.Claimed.class,
        store.exchangeDeviceCode(
            authorization.deviceCode().expose(), authorization, new IssuedToken.Access<>(token)));
    assertEquals(List.of(), live(store, List.of(token)));
  }

  /**
   * Keys the claim on the presented device code, not the record's.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "keys the claim on the presented device code, not the record's"
          + " [contract:device-code-exchange/keys-claim-presented-device-code]")
  default void keysOnThePresentedDeviceCode() throws Exception {
    DeviceCodeExchangeContractServices<TClient, TUser, TStore> services =
        newServices(new HoldPoint());
    DeviceAuthorizationService<TClient, TUser> devices = services.deviceAuthorizationService();
    TStore store = services.tokenService();
    DeviceAuthorization<TClient, TUser> presented = approved(devices);
    DeviceAuthorization<TClient, TUser> other = approved(devices);
    CodeExchangeOutcome<TClient, TUser> outcome =
        store.exchangeDeviceCode(
            presented.deviceCode().expose(),
            presented.toBuilder().deviceCode(other.deviceCode()).build(),
            new IssuedToken.Access<>(tokenFor()));
    assertInstanceOf(CodeExchangeOutcome.Exchanged.class, outcome);
    assertFalse(claimable(devices, presented), "the presented device code is spent");
    assertTrue(
        claimable(devices, other),
        "a device code the record names but nobody presented stays claimable");
  }

  /**
   * Persists exactly one token for concurrent exchanges of one device code.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "persists exactly one token for 8 concurrent exchanges of one device code"
          + " [contract:device-code-exchange/persists-exactly-token-n-concurrent]")
  default void concurrentExchangesPersistOneToken() throws Exception {
    DeviceCodeExchangeContractServices<TClient, TUser, TStore> services =
        newServices(new HoldPoint());
    TStore store = services.tokenService();
    DeviceAuthorization<TClient, TUser> authorization =
        approved(services.deviceAuthorizationService());
    List<Token<TClient, TUser>> tokens = new ArrayList<>();
    for (int i = 0; i < CONCURRENT_CALLERS; i++) {
      tokens.add(tokenFor());
    }
    List<@Nullable Token<TClient, TUser>> results =
        AuthRequestFixtures.race(
            CONCURRENT_CALLERS, i -> exchange(store, authorization, tokens.get(i)));
    assertEquals(
        1,
        AuthRequestFixtures.winners(results).size(),
        "exchangeDeviceCode must claim its authorization once");
    assertEquals(
        1,
        live(store, tokens).size(),
        "a losing exchange must persist nothing: a token saved before the claim is decided stays"
            + " live for a device that was refused");
  }

  /**
   * Refuses a second exchange that starts while the first is held after its claim.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "refuses a second exchange that starts while the first is held after its claim"
          + " [contract:device-code-exchange/refuses-second-exchange-starts-first]")
  default void refusesASecondExchangeDuringAHeldOne() throws Exception {
    assumeTrue(exchangeAwaitsBarrier(), "exchangeDeviceCode cannot be held");
    HoldPoint barrier = new HoldPoint();
    DeviceCodeExchangeContractServices<TClient, TUser, TStore> services = newServices(barrier);
    TStore store = services.tokenService();
    DeviceAuthorization<TClient, TUser> authorization =
        approved(services.deviceAuthorizationService());
    Token<TClient, TUser> first = tokenFor();
    Token<TClient, TUser> second = tokenFor();
    Hold hold = barrier.arm();
    CompletableFuture<@Nullable Token<TClient, TUser>> held =
        Races.start(() -> exchange(store, authorization, first)).result();
    HoldPoint.untilHeld(hold, held, unheld());
    CompletableFuture<@Nullable Token<TClient, TUser>> racing =
        Races.start(() -> exchange(store, authorization, second)).result();
    HoldPoint.settledWithin(racing, blockedAfter());
    hold.open();
    assertEquals(first.accessToken().expose(), accessOf(HoldPoint.settle(held).value()));
    Outcome<@Nullable Token<TClient, TUser>> lost = HoldPoint.settle(racing);
    assertNull(lost.failure());
    assertNull(lost.value());
    assertEquals(List.of(first.accessToken().expose()), live(store, List.of(first, second)));
  }

  /**
   * Leaves the authorization claimable and persists nothing when the token cannot be persisted.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "leaves the authorization claimable and persists nothing when the token cannot be persisted"
          + " [contract:device-code-exchange/leaves-authorization-claimable-persists-nothing]")
  default void aFailedPersistLeavesTheAuthorizationClaimable() throws Exception {
    DeviceCodeExchangeContractServices<TClient, TUser, TStore> services =
        newServices(new HoldPoint());
    DeviceAuthorizationService<TClient, TUser> devices = services.deviceAuthorizationService();
    TStore store = services.tokenService();
    DeviceAuthorization<TClient, TUser> authorization = approved(devices);
    Token<TClient, TUser> valid = tokenFor();
    Token<TClient, TUser> unpersistable = unpersistable(valid);
    if (unpersistable == null) {
      abort("no unpersistable token (unpersistable() answers null)");
      return;
    }
    Outcome<@Nullable Token<TClient, TUser>> outcome =
        HoldPoint.settle(Races.start(() -> exchange(store, authorization, unpersistable)).result());
    if (!outcome.failed()) {
      assertNull(outcome.value());
    }
    assertTrue(
        claimable(devices, authorization), "a failed exchange must not spend the user's approval");
    assertNull(store.getToken(valid.accessToken().expose()));
    Token<TClient, TUser> retry = tokenFor();
    assertEquals(retry.accessToken().expose(), accessOf(exchange(store, authorization, retry)));
  }

  /**
   * Rolls the claim back when the insert fails after it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "rolls the claim back when the insert fails after it"
          + " [contract:device-code-exchange/rolls-claim-back-insert-fails]")
  default void aFailedInsertRollsTheClaimBack() throws Exception {
    assumeTrue(exchangeAwaitsBarrier(), "exchangeDeviceCode cannot be held");
    HoldPoint barrier = new HoldPoint();
    DeviceCodeExchangeContractServices<TClient, TUser, TStore> services = newServices(barrier);
    DeviceAuthorizationService<TClient, TUser> devices = services.deviceAuthorizationService();
    TStore store = services.tokenService();
    DeviceAuthorization<TClient, TUser> authorization = approved(devices);
    Token<TClient, TUser> token = tokenFor();
    Hold hold = barrier.arm();
    CompletableFuture<@Nullable Token<TClient, TUser>> call =
        Races.start(() -> exchange(store, authorization, token)).result();
    HoldPoint.untilHeld(hold, call, unheld());
    hold.fail(new IllegalStateException("forced insert failure"));
    Outcome<@Nullable Token<TClient, TUser>> outcome = HoldPoint.settle(call);
    if (!outcome.failed()) {
      assertNull(outcome.value());
    }
    assertTrue(
        claimable(devices, authorization),
        "the claim and the insert are one step: a failed insert must leave the authorization"
            + " claimable");
    assertEquals(List.of(), live(store, List.of(token)));
    Token<TClient, TUser> retry = tokenFor();
    assertEquals(retry.accessToken().expose(), accessOf(exchange(store, authorization, retry)));
  }

  private DeviceCodeExchangeContractServices<TClient, TUser, TStore> openOrAbort(
      DeviceCodeExchangeContractServices<TClient, TUser, TStore> services) throws Exception {
    DeviceCodeExchangeContractServices<TClient, TUser, TStore> handle = openHandle(services);
    if (handle == null) {
      abort("no openHandle");
      throw new AssertionError("unreachable");
    }
    return handle;
  }

  private DeviceAuthorization<TClient, TUser> approvedThroughClosedHandle(
      DeviceCodeExchangeContractServices<TClient, TUser, TStore> services) throws Exception {
    DeviceCodeExchangeContractServices<TClient, TUser, TStore> writer = openOrAbort(services);
    try {
      return approved(writer.deviceAuthorizationService());
    } finally {
      closeHandle(writer);
    }
  }

  /**
   * Independent handles: exchanges an authorization approved through one handle after that handle
   * closes.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "independent handles: exchanges an authorization approved through one handle after that"
          + " handle closes"
          + " [contract:device-code-exchange/independent-handles/exchanges-authorization-after-writer-closes]")
  default void exchangesAcrossHandles() throws Exception {
    DeviceCodeExchangeContractServices<TClient, TUser, TStore> services =
        newServices(new HoldPoint());
    DeviceAuthorization<TClient, TUser> authorization = approvedThroughClosedHandle(services);
    Token<TClient, TUser> token = tokenFor();
    DeviceCodeExchangeContractServices<TClient, TUser, TStore> reader = openOrAbort(services);
    CodeExchangeOutcome<TClient, TUser> outcome;
    try {
      outcome =
          reader
              .tokenService()
              .exchangeDeviceCode(
                  authorization.deviceCode().expose(),
                  authorization,
                  new IssuedToken.Access<>(token));
    } finally {
      closeHandle(reader);
    }
    assertInstanceOf(
        CodeExchangeOutcome.Exchanged.class,
        outcome,
        "an approval must outlive the worker connection that saved it");
    assertEquals(
        List.of(token.accessToken().expose()), live(services.tokenService(), List.of(token)));
  }

  /**
   * Independent handles: hands an authorization to exactly one of the handles exchanging it at
   * once.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "independent handles: hands an authorization to exactly one of 8 independent handles"
          + " exchanging it at once"
          + " [contract:device-code-exchange/independent-handles/hands-authorization-exactly-n-handles]")
  default void oneRedemptionAcrossHandles() throws Exception {
    DeviceCodeExchangeContractServices<TClient, TUser, TStore> services =
        newServices(new HoldPoint());
    DeviceAuthorization<TClient, TUser> authorization = approvedThroughClosedHandle(services);
    List<Token<TClient, TUser>> tokens = new ArrayList<>();
    List<DeviceCodeExchangeContractServices<TClient, TUser, TStore>> handles = new ArrayList<>();
    List<CodeExchangeOutcome<TClient, TUser>> outcomes;
    try {
      for (int i = 0; i < CONCURRENT_CALLERS; i++) {
        tokens.add(tokenFor());
        handles.add(openOrAbort(services));
      }
      outcomes =
          AuthRequestFixtures.race(
              CONCURRENT_CALLERS,
              i ->
                  handles
                      .get(i)
                      .tokenService()
                      .exchangeDeviceCode(
                          authorization.deviceCode().expose(),
                          authorization,
                          new IssuedToken.Access<>(tokens.get(i))));
    } finally {
      for (DeviceCodeExchangeContractServices<TClient, TUser, TStore> handle : handles) {
        closeHandle(handle);
      }
    }
    List<String> winners = new ArrayList<>();
    int claimed = 0;
    for (int i = 0; i < outcomes.size(); i++) {
      if (outcomes.get(i) instanceof CodeExchangeOutcome.Exchanged<TClient, TUser>) {
        winners.add(tokens.get(i).accessToken().expose());
      } else if (outcomes.get(i) instanceof CodeExchangeOutcome.Claimed<TClient, TUser>) {
        claimed++;
      }
    }
    assertEquals(
        1,
        winners.size(),
        "workers with their own connections polling one device code at once must not each"
            + " receive a token");
    assertEquals(CONCURRENT_CALLERS - 1, claimed);
    assertEquals(winners, live(services.tokenService(), tokens));
    assertFalse(claimable(services.deviceAuthorizationService(), authorization));
  }

  /**
   * Not run across independent handles: an authorization's survival and single redemption across
   * workers is not covered (no openHandle).
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "not run across independent handles — an authorization's survival and single redemption"
          + " across workers is not covered (no openHandle)"
          + " [contract:device-code-exchange/independent-handles-not-covered]")
  default void independentHandlesNotCovered() throws Exception {
    assumeFalse(openHandle(newServices(new HoldPoint())) != null, "openHandle given");
    abort("not run across independent handles: no openHandle");
  }
}
