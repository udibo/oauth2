package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.abort;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.udibo.oauth2.AuthorizationCodeTokenStore;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.RefreshTokenStore;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.contract.HoldPoint.Hold;
import com.udibo.oauth2.testing.contract.HoldPoint.Outcome;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code token-rotation} contract suite ({@code conformance/contracts/token-rotation.yaml}):
 * {@link RefreshTokenStore#rotate} under concurrent callers, against revocation, and through the
 * refresh token grant. Each case asserts the store's end state, not only what each call answered.
 *
 * <p>The store under test calls {@link TokenRotationBarriers#afterClaim()} inside {@code rotate},
 * between its claim and its insert, so the suite can hold a rotation there and race another call
 * against it. Only a store whose {@code rotate} never yields between its claim and its insert, such
 * as {@code MemoryTokenStore} under its one lock, answers {@code false} from {@link
 * #rotateAwaitsBarrier()}; the suite then runs those schedules as overlapping calls.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 * @param <TStore> the store type
 */
public interface TokenRotationContract<
    TClient extends Client,
    TUser extends User,
    TStore extends
        AuthorizationCodeTokenStore<TClient, TUser> & RefreshTokenStore<TClient, TUser>> {
  /** Concurrent callers in the race cases. */
  int CONCURRENT_CALLERS = 8;

  /**
   * A fresh, empty store for one test, calling {@code barriers.afterClaim()} between its claim and
   * its insert. A store that answers {@code false} from {@link #rotateAwaitsBarrier()} ignores it.
   *
   * @param barriers the suite's barrier
   * @return the store under test
   * @throws Exception when it cannot be built
   */
  TStore newStore(TokenRotationBarriers barriers) throws Exception;

  /**
   * A distinct client for {@code seq}.
   *
   * @param seq the sequence number
   * @return the client
   */
  TClient client(int seq);

  /**
   * A distinct user for {@code seq}.
   *
   * @param seq the sequence number
   * @return the user
   */
  TUser user(int seq);

  /**
   * Whether {@code rotate} calls the barrier. {@code true} by default.
   *
   * @return whether rotations can be held
   */
  default boolean rotateAwaitsBarrier() {
    return true;
  }

  /**
   * How long the suite lets a call run against a held rotation before releasing it. A store backed
   * by a remote database needs this well above its latency. 100 milliseconds by default.
   *
   * @return the wait
   */
  default Duration blockedAfter() {
    return Duration.ofMillis(100);
  }

  /**
   * A new rotation-family id the store accepts. A random UUID by default.
   *
   * @return the id
   */
  default String familyId() {
    return UUID.randomUUID().toString();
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
   * For a durable store several processes share: a new handle onto the backing store {@code store}
   * set up, with its own connection. {@code null} by default, for an in-memory store; the suite
   * then aborts the independent-handle cases as not covered.
   *
   * @param store the store from {@link #newStore}
   * @return a new handle, or {@code null}
   * @throws Exception when it cannot be opened
   */
  default @Nullable TStore openHandle(TStore store) throws Exception {
    return null;
  }

  /**
   * Closes a handle {@link #openHandle} opened. Does nothing by default.
   *
   * @param handle the handle
   * @throws Exception when it cannot be closed
   */
  default void closeHandle(TStore handle) throws Exception {}

  private Instant now() {
    return clock().instant();
  }

  private RefreshToken<TClient, TUser> member(String familyId) {
    Instant now = now();
    return RefreshToken.of(
            Token.<TClient, TUser>builder(Secret.of(UUID.randomUUID().toString()), client(1))
                .user(user(1))
                .accessTokenExpiresAt(now.plusSeconds(60))
                .build(),
            Secret.of(UUID.randomUUID().toString()))
        .withRefreshTokenExpiresAt(now.plusSeconds(600))
        .withFamily(familyId, now.minusSeconds(60));
  }

  private RefreshToken<TClient, TUser> savedMember(TStore store, String familyId) throws Exception {
    RefreshToken<TClient, TUser> token = member(familyId);
    store.saveRefreshToken(token);
    return token;
  }

  private List<RefreshToken<TClient, TUser>> live(
      TStore store, List<RefreshToken<TClient, TUser>> tokens) throws Exception {
    List<RefreshToken<TClient, TUser>> found = new ArrayList<>();
    for (RefreshToken<TClient, TUser> token : tokens) {
      if (store.getRefreshToken(token.refreshToken().expose()) != null
          || store.getToken(token.token().accessToken().expose()) != null) {
        found.add(token);
      }
    }
    return found;
  }

  private List<String> liveOf(TStore store, List<String> refreshTokens) throws Exception {
    List<String> found = new ArrayList<>();
    for (String refreshToken : refreshTokens) {
      if (store.getRefreshToken(refreshToken) != null) {
        found.add(refreshToken);
      }
    }
    return found;
  }

  private static String refreshValue(@Nullable RefreshToken<?, ?> token) {
    return token == null ? "none" : token.refreshToken().expose();
  }

  private static String unheld() {
    return "rotate settled without calling barriers.afterClaim(); wire the barrier into rotate"
        + " between its claim and its insert, or, only if rotate never yields between them,"
        + " answer false from rotateAwaitsBarrier()";
  }

  /** Rotates {@code parent} into {@code next} while {@code during} runs, held when possible. */
  private <T extends @Nullable Object> List<Outcome<?>> whileRotating(
      HoldPoint barrier,
      TStore store,
      RefreshToken<TClient, TUser> parent,
      RefreshToken<TClient, TUser> next,
      java.util.concurrent.Callable<T> during)
      throws Exception {
    if (!rotateAwaitsBarrier()) {
      CompletableFuture<@Nullable RefreshToken<TClient, TUser>> rotation =
          Races.start(() -> store.rotate(parent, next)).result();
      CompletableFuture<T> other = Races.start(during).result();
      return List.of(HoldPoint.settle(rotation), HoldPoint.settle(other));
    }
    Hold hold = barrier.arm();
    CompletableFuture<@Nullable RefreshToken<TClient, TUser>> rotation =
        Races.start(() -> store.rotate(parent, next)).result();
    HoldPoint.untilHeld(hold, rotation, unheld());
    CompletableFuture<T> other = Races.start(during).result();
    HoldPoint.settledWithin(other, blockedAfter());
    hold.open();
    return List.of(HoldPoint.settle(rotation), HoldPoint.settle(other));
  }

  private void assertRevokedWhileRotating(
      List<Outcome<?>> outcomes,
      TStore store,
      RefreshToken<TClient, TUser> parent,
      RefreshToken<TClient, TUser> next,
      String message)
      throws Exception {
    Outcome<?> rotated = outcomes.get(0);
    Outcome<?> revoked = outcomes.get(1);
    assertNull(revoked.failure(), "the revocation failed: " + revoked.failure());
    assertNull(rotated.failure(), "the rotation failed: " + rotated.failure());
    String value = refreshValue((RefreshToken<?, ?>) rotated.value());
    assertTrue(
        value.equals("none") || value.equals(next.refreshToken().expose()),
        "rotate answered neither nothing nor the successor");
    assertEquals(List.of(), live(store, List.of(parent, next)), message);
  }

  /**
   * Refuses to rotate a member of a family revoked before it began.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Refuses to rotate a member of a family revoked before it began"
          + " [contract:token-rotation/refuses-rotate-member-family-revoked]")
  default void refusesARotationInARevokedFamily() throws Exception {
    TStore store = newStore(new HoldPoint());
    String family = familyId();
    RefreshToken<TClient, TUser> parent = savedMember(store, family);
    RefreshToken<TClient, TUser> next = member(family);
    store.revokeFamily(family);
    assertNull(store.rotate(parent, next));
    assertEquals(
        List.of(),
        live(store, List.of(parent, next)),
        "a rotation that starts after its family was revoked must not give the family a live"
            + " member again");
  }

  /**
   * Leaves no live member when the family is revoked while a rotation is in flight.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Leaves no live member when the family is revoked while a rotation is in flight"
          + " [contract:token-rotation/leaves-no-live-member-family]")
  default void revokingTheFamilyDuringARotationLeavesNoLiveMember() throws Exception {
    HoldPoint barrier = new HoldPoint();
    TStore store = newStore(barrier);
    String family = familyId();
    RefreshToken<TClient, TUser> parent = savedMember(store, family);
    RefreshToken<TClient, TUser> next = member(family);
    assertRevokedWhileRotating(
        whileRotating(barrier, store, parent, next, () -> store.revokeFamily(family)),
        store,
        parent,
        next,
        "revokeFamily must wait for a rotation holding the family, or the successor that rotation"
            + " commits afterwards stays live in a family the server revoked");
  }

  /**
   * Leaves no live member when the code that issued the family is replayed while a rotation is in
   * flight.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Leaves no live member when the code that issued the family is replayed while a rotation is"
          + " in flight [contract:token-rotation/leaves-no-live-member-code]")
  default void replayingTheCodeDuringARotationLeavesNoLiveMember() throws Exception {
    HoldPoint barrier = new HoldPoint();
    TStore store = newStore(barrier);
    String family = familyId();
    String code = "replayed-while-rotating";
    RefreshToken<TClient, TUser> member = member(family);
    RefreshToken<TClient, TUser> parent =
        member.withToken(member.token().toBuilder().code(Secret.of(code)).build());
    store.saveRefreshToken(parent);
    RefreshToken<TClient, TUser> next = member(family);
    assertRevokedWhileRotating(
        whileRotating(barrier, store, parent, next, () -> store.revokeCode(code, client(1), null)),
        store,
        parent,
        next,
        "revokeCode must revoke the code's families as revokeFamily does, waiting for a rotation"
            + " holding one, or the successor that rotation commits afterwards stays live after"
            + " the code's replay");
  }

  /**
   * Leaves no live member when the user's tokens are revoked while a rotation is in flight.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Leaves no live member when the user's tokens are revoked while a rotation is in flight"
          + " [contract:token-rotation/leaves-no-live-member-users]")
  default void revokingTheUserDuringARotationLeavesNoLiveMember() throws Exception {
    HoldPoint barrier = new HoldPoint();
    TStore store = newStore(barrier);
    String family = familyId();
    RefreshToken<TClient, TUser> parent = savedMember(store, family);
    RefreshToken<TClient, TUser> next = member(family);
    assertRevokedWhileRotating(
        whileRotating(barrier, store, parent, next, () -> store.revokeByUser(user(1).id())),
        store,
        parent,
        next,
        "revokeByUser must revoke each of the user's families as revokeFamily does, waiting for a"
            + " rotation holding one, or the successor that rotation commits afterwards stays live"
            + " after the user's tokens were revoked");
  }

  /**
   * Leaves no live member when the rotated-out token is revoked while its rotation is in flight.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Leaves no live member when the rotated-out token is revoked while its rotation is in flight"
          + " [contract:token-rotation/leaves-no-live-member-revoke]")
  default void revokingTheRotatedOutTokenDuringARotationLeavesNoLiveMember() throws Exception {
    HoldPoint barrier = new HoldPoint();
    TStore store = newStore(barrier);
    String family = familyId();
    RefreshToken<TClient, TUser> parent = savedMember(store, family);
    RefreshToken<TClient, TUser> next = member(family);
    String value = parent.refreshToken().expose();
    assertRevokedWhileRotating(
        whileRotating(
            barrier,
            store,
            parent,
            next,
            () -> {
              if (store.revoke(value, TokenTypeHint.REFRESH_TOKEN)) {
                return true;
              }
              @Nullable RefreshToken<TClient, TUser> tombstone =
                  store.getRevokedRefreshToken(value);
              @Nullable String tombstoneFamily = tombstone == null ? null : tombstone.familyId();
              if (tombstone == null || tombstone.rotatedAt() == null || tombstoneFamily == null) {
                return false;
              }
              return store.revokeFamily(tombstoneFamily);
            }),
        store,
        parent,
        next,
        "revoke must either remove the token before a rotation claims it or answer false once the"
            + " rotation's tombstone, with rotatedAt and its family, is visible to"
            + " getRevokedRefreshToken, or the revocation endpoint cannot reach the family and the"
            + " successor stays live after the sign-out");
  }

  /**
   * Revokes the successor of a rotation that committed before the family was revoked.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Revokes the successor of a rotation that committed before the family was revoked"
          + " [contract:token-rotation/revokes-successor-rotation-committed-before]")
  default void revokesACommittedSuccessor() throws Exception {
    TStore store = newStore(new HoldPoint());
    String family = familyId();
    RefreshToken<TClient, TUser> parent = savedMember(store, family);
    RefreshToken<TClient, TUser> next = member(family);
    assertEquals(next.refreshToken().expose(), refreshValue(store.rotate(parent, next)));
    assertTrue(store.revokeFamily(family));
    assertEquals(List.of(), live(store, List.of(parent, next)));
  }

  /**
   * Gives concurrent rotations of one refresh token exactly one successor.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Gives concurrent rotations of one refresh token exactly one successor"
          + " [contract:token-rotation/gives-concurrent-rotations-refresh-token]")
  default void concurrentRotationsGiveOneSuccessor() throws Exception {
    TStore store = newStore(new HoldPoint());
    String family = familyId();
    RefreshToken<TClient, TUser> parent = savedMember(store, family);
    List<RefreshToken<TClient, TUser>> successors = new ArrayList<>();
    for (int i = 0; i < CONCURRENT_CALLERS; i++) {
      successors.add(member(family));
    }
    List<@Nullable RefreshToken<TClient, TUser>> results =
        AuthRequestFixtures.race(CONCURRENT_CALLERS, i -> store.rotate(parent, successors.get(i)));
    assertEquals(
        1,
        AuthRequestFixtures.winners(results).size(),
        "rotate must claim its parent once, however many callers race");
    List<RefreshToken<TClient, TUser>> all = new ArrayList<>(successors);
    all.add(parent);
    assertEquals(1, live(store, all).size());
  }

  /**
   * Refuses a second rotation that starts while the first is held after its claim.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Refuses a second rotation that starts while the first is held after its claim"
          + " [contract:token-rotation/refuses-second-rotation-starts-first]")
  default void refusesASecondRotationDuringAHeldOne() throws Exception {
    assumeTrue(rotateAwaitsBarrier(), "rotate cannot be held (rotateAwaitsBarrier() is false)");
    HoldPoint barrier = new HoldPoint();
    TStore store = newStore(barrier);
    String family = familyId();
    RefreshToken<TClient, TUser> parent = savedMember(store, family);
    RefreshToken<TClient, TUser> first = member(family);
    RefreshToken<TClient, TUser> second = member(family);
    List<Outcome<?>> outcomes =
        whileRotating(barrier, store, parent, first, () -> store.rotate(parent, second));
    assertNull(outcomes.get(0).failure());
    assertNull(outcomes.get(1).failure());
    assertEquals(
        first.refreshToken().expose(), refreshValue((RefreshToken<?, ?>) outcomes.get(0).value()));
    assertNull(outcomes.get(1).value());
    assertEquals(List.of(first), live(store, List.of(parent, first, second)));
  }

  private static void assertInvalidGrant(@Nullable Throwable failure) {
    OAuth2Exception error = assertInstanceOf(OAuth2Exception.class, failure);
    assertEquals(ErrorCode.Standard.INVALID_GRANT, error.code());
  }

  private static String refreshOf(IssuedToken<?, ?> token) {
    if (token instanceof IssuedToken.WithRefresh<?, ?> w) {
      return w.refresh().refreshToken().expose();
    }
    throw new AssertionError("the refresh grant answered no refresh token");
  }

  /**
   * Answers a refresh that loses the claim to a concurrent one with invalid_grant, keeping the
   * winner's successor.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Answers a refresh that loses the claim to a concurrent one with invalid_grant, keeping the"
          + " winner's successor [contract:token-rotation/answers-refresh-loses-claim-concurrent]")
  default void aRefreshThatLosesTheClaimIsRefused() throws Exception {
    TStore store = newStore(new HoldPoint());
    RefreshToken<TClient, TUser> parent = savedMember(store, familyId());
    CompletableFuture<@Nullable Void> held = new CompletableFuture<>();
    CompletableFuture<@Nullable Void> release = new CompletableFuture<>();
    int[] rotations = {0};
    Refresher<TClient, TUser> refresher =
        new Refresher<>(
            new ObservedRefreshTokenStore<>(store) {
              @Override
              public @Nullable RefreshToken<TClient, TUser> rotate(
                  RefreshToken<TClient, TUser> current, RefreshToken<TClient, TUser> next)
                  throws Exception {
                boolean first;
                synchronized (rotations) {
                  first = rotations[0]++ == 0;
                }
                if (first) {
                  held.complete(null);
                  release.get(30, TimeUnit.SECONDS);
                }
                return super.rotate(current, next);
              }
            },
            clock(),
            client(1));
    CompletableFuture<IssuedToken<TClient, TUser>> first =
        Races.start(() -> refresher.refresh(parent.refreshToken().expose())).result();
    HoldPoint.untilHeld(
        new Hold(held, release), first, "the refresh grant settled without calling rotate");
    IssuedToken<TClient, TUser> second = refresher.refresh(parent.refreshToken().expose());
    release.complete(null);
    assertInvalidGrant(HoldPoint.settle(first).failure());
    assertEquals(
        List.of(),
        refresher.reuseEvents,
        "losing the claim is a race, not a replay of a rotated-out token");
    List<String> candidates = new ArrayList<>(refresher.issued);
    candidates.add(0, parent.refreshToken().expose());
    assertEquals(List.of(refreshOf(second)), liveOf(store, candidates));
  }

  /**
   * Answers a replay that arrives while a rotation is held after its claim with invalid_grant,
   * without revoking the family.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Answers a replay that arrives while a rotation is held after its claim with invalid_grant,"
          + " without revoking the family"
          + " [contract:token-rotation/answers-replay-arrives-rotation-held]")
  default void aReplayDuringAHeldRotationIsRefusedWithoutRevoking() throws Exception {
    assumeTrue(rotateAwaitsBarrier(), "rotate cannot be held (rotateAwaitsBarrier() is false)");
    HoldPoint barrier = new HoldPoint();
    TStore store = newStore(barrier);
    RefreshToken<TClient, TUser> parent = savedMember(store, familyId());
    Refresher<TClient, TUser> refresher = new Refresher<>(store, clock(), client(1));
    Hold hold = barrier.arm();
    CompletableFuture<IssuedToken<TClient, TUser>> first =
        Races.start(() -> refresher.refresh(parent.refreshToken().expose())).result();
    HoldPoint.untilHeld(hold, first, unheld());
    CompletableFuture<IssuedToken<TClient, TUser>> replay =
        Races.start(() -> refresher.refresh(parent.refreshToken().expose())).result();
    HoldPoint.settledWithin(replay, blockedAfter());
    hold.open();
    Outcome<IssuedToken<TClient, TUser>> firstOutcome = HoldPoint.settle(first);
    Outcome<IssuedToken<TClient, TUser>> replayOutcome = HoldPoint.settle(replay);
    assertNull(firstOutcome.failure(), "the held refresh failed: " + firstOutcome.failure());
    assertInvalidGrant(replayOutcome.failure());
    assertEquals(
        List.of(),
        refresher.reuseEvents,
        "a replay inside the claim-to-insert gap found no live successor and was taken for theft");
    List<String> candidates = new ArrayList<>(refresher.issued);
    candidates.add(0, parent.refreshToken().expose());
    IssuedToken<TClient, TUser> won = firstOutcome.value();
    assertNotNull(won);
    assertEquals(List.of(refreshOf(won)), liveOf(store, candidates));
  }

  /**
   * Does not hold a rotation in another family behind a held one.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Does not hold a rotation in another family behind a held one"
          + " [contract:token-rotation/does-not-hold-rotation-another]")
  default void aHeldRotationDoesNotBlockAnotherFamily() throws Exception {
    HoldPoint barrier = new HoldPoint();
    TStore store = newStore(barrier);
    String family = familyId();
    String otherFamily = familyId();
    RefreshToken<TClient, TUser> parent = savedMember(store, family);
    RefreshToken<TClient, TUser> next = member(family);
    RefreshToken<TClient, TUser> otherParent = savedMember(store, otherFamily);
    RefreshToken<TClient, TUser> otherNext = member(otherFamily);
    if (!rotateAwaitsBarrier()) {
      CompletableFuture<@Nullable RefreshToken<TClient, TUser>> a =
          Races.start(() -> store.rotate(parent, next)).result();
      CompletableFuture<@Nullable RefreshToken<TClient, TUser>> b =
          Races.start(() -> store.rotate(otherParent, otherNext)).result();
      assertEquals(next.refreshToken().expose(), refreshValue(HoldPoint.settle(a).value()));
      assertEquals(otherNext.refreshToken().expose(), refreshValue(HoldPoint.settle(b).value()));
      return;
    }
    Hold hold = barrier.arm();
    CompletableFuture<@Nullable RefreshToken<TClient, TUser>> rotation =
        Races.start(() -> store.rotate(parent, next)).result();
    HoldPoint.untilHeld(hold, rotation, unheld());
    CompletableFuture<@Nullable RefreshToken<TClient, TUser>> other =
        Races.start(() -> store.rotate(otherParent, otherNext)).result();
    boolean settled = HoldPoint.settledWithin(other, Duration.ofSeconds(5));
    hold.open();
    assertTrue(
        settled,
        "the family lock must be keyed by family, so one login's rotation never waits on"
            + " another's");
    assertEquals(otherNext.refreshToken().expose(), refreshValue(HoldPoint.settle(other).value()));
    assertEquals(next.refreshToken().expose(), refreshValue(HoldPoint.settle(rotation).value()));
  }

  /**
   * A successor built from {@code member} that the store cannot persist: for example, one whose
   * client's {@code id()} throws when the store reads it. {@code null} by default, which aborts the
   * persistence-failure case as not covered.
   *
   * @param member a valid successor
   * @return the unpersistable successor, or {@code null}
   */
  default @Nullable RefreshToken<TClient, TUser> unpersistable(
      RefreshToken<TClient, TUser> member) {
    return null;
  }

  /**
   * Leaves the parent live and persists nothing when the successor cannot be persisted.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Leaves the parent live and persists nothing when the successor cannot be persisted"
          + " [contract:token-rotation/leaves-parent-live-persists-nothing]")
  default void aFailedPersistLeavesTheParentLive() throws Exception {
    TStore store = newStore(new HoldPoint());
    String family = familyId();
    RefreshToken<TClient, TUser> parent = savedMember(store, family);
    RefreshToken<TClient, TUser> unpersistable = unpersistable(member(family));
    if (unpersistable == null) {
      abort("no unpersistable successor (unpersistable() answers null)");
      return;
    }
    Outcome<@Nullable RefreshToken<TClient, TUser>> outcome =
        HoldPoint.settle(Races.start(() -> store.rotate(parent, unpersistable)).result());
    if (!outcome.failed()) {
      assertNull(outcome.value());
    }
    assertNotNull(
        store.getRefreshToken(parent.refreshToken().expose()),
        "a failed rotation must not spend its parent");
    assertNull(store.getToken(unpersistable.token().accessToken().expose()));
    RefreshToken<TClient, TUser> retry = member(family);
    assertEquals(retry.refreshToken().expose(), refreshValue(store.rotate(parent, retry)));
  }

  /**
   * Rolls the claim back when the insert fails after it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Rolls the claim back when the insert fails after it"
          + " [contract:token-rotation/rolls-claim-back-insert-fails]")
  default void aFailedInsertRollsTheClaimBack() throws Exception {
    assumeTrue(rotateAwaitsBarrier(), "rotate cannot be held (rotateAwaitsBarrier() is false)");
    HoldPoint barrier = new HoldPoint();
    TStore store = newStore(barrier);
    String family = familyId();
    RefreshToken<TClient, TUser> parent = savedMember(store, family);
    RefreshToken<TClient, TUser> next = member(family);
    Hold hold = barrier.arm();
    CompletableFuture<@Nullable RefreshToken<TClient, TUser>> rotation =
        Races.start(() -> store.rotate(parent, next)).result();
    HoldPoint.untilHeld(hold, rotation, unheld());
    hold.fail(new IllegalStateException("forced insert failure"));
    Outcome<@Nullable RefreshToken<TClient, TUser>> outcome = HoldPoint.settle(rotation);
    if (!outcome.failed()) {
      assertNull(outcome.value());
    }
    assertNotNull(
        store.getRefreshToken(parent.refreshToken().expose()),
        "the claim and the insert are one step: a failed insert must leave the parent live");
    assertEquals(List.of(), live(store, List.of(next)));
    assertNull(store.getRevokedRefreshToken(next.refreshToken().expose()));
    RefreshToken<TClient, TUser> retry = member(family);
    assertEquals(
        retry.refreshToken().expose(),
        refreshValue(store.rotate(parent, retry)),
        "a failed rotation must release the family");
  }

  private TStore openOrAbort(TStore store) throws Exception {
    TStore handle = openHandle(store);
    if (handle == null) {
      abort("no openHandle: cross-worker rotation is not covered");
      throw new AssertionError("unreachable");
    }
    return handle;
  }

  /**
   * Independent handles: rotates a refresh token saved through one handle after that handle closes.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "independent handles: rotates a refresh token saved through one handle after that handle"
          + " closes [contract:token-rotation/independent-handles/rotates-token-after-writer-closes]")
  default void rotatesAcrossHandles() throws Exception {
    TStore store = newStore(new HoldPoint());
    String family = familyId();
    RefreshToken<TClient, TUser> parent = member(family);
    TStore writer = openOrAbort(store);
    try {
      writer.saveRefreshToken(parent);
    } finally {
      closeHandle(writer);
    }
    RefreshToken<TClient, TUser> successor = member(family);
    TStore reader = openOrAbort(store);
    RefreshToken<TClient, TUser> rotated;
    try {
      rotated = reader.rotate(parent, successor);
    } finally {
      closeHandle(reader);
    }
    assertEquals(
        successor.refreshToken().expose(),
        refreshValue(rotated),
        "a refresh token must outlive the worker connection that saved it");
    assertEquals(
        List.of(successor.refreshToken().expose()),
        liveOf(store, List.of(parent.refreshToken().expose(), successor.refreshToken().expose())));
  }

  /**
   * Independent handles: gives a refresh token exactly one successor across 8 independent handles
   * rotating it at once.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "independent handles: gives a refresh token exactly one successor across 8 independent"
          + " handles rotating it at once"
          + " [contract:token-rotation/independent-handles/one-successor-n-handles]")
  default void oneSuccessorAcrossHandles() throws Exception {
    TStore store = newStore(new HoldPoint());
    String family = familyId();
    RefreshToken<TClient, TUser> parent = member(family);
    TStore writer = openOrAbort(store);
    try {
      writer.saveRefreshToken(parent);
    } finally {
      closeHandle(writer);
    }
    List<RefreshToken<TClient, TUser>> successors = new ArrayList<>();
    List<TStore> handles = new ArrayList<>();
    try {
      for (int i = 0; i < CONCURRENT_CALLERS; i++) {
        successors.add(member(family));
        handles.add(openOrAbort(store));
      }
      List<@Nullable RefreshToken<TClient, TUser>> results =
          AuthRequestFixtures.race(
              CONCURRENT_CALLERS, i -> handles.get(i).rotate(parent, successors.get(i)));
      assertEquals(
          1,
          AuthRequestFixtures.winners(results).size(),
          "workers with their own connections rotating one refresh token at once must not each"
              + " mint a successor");
    } finally {
      for (TStore handle : handles) {
        closeHandle(handle);
      }
    }
    List<RefreshToken<TClient, TUser>> all = new ArrayList<>(successors);
    all.add(parent);
    assertEquals(1, live(store, all).size());
  }

  /**
   * Not run across independent handles: a refresh token's survival and single rotation across
   * workers is not covered (no openHandle).
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Not run across independent handles: a refresh token's survival and single rotation across"
          + " workers is not covered (no openHandle)"
          + " [contract:token-rotation/independent-handles-not-covered]")
  default void independentHandlesNotCovered() throws Exception {
    TStore store = newStore(new HoldPoint());
    org.junit.jupiter.api.Assumptions.assumeFalse(openHandle(store) != null, "openHandle given");
    abort("not run across independent handles: no openHandle");
  }
}
