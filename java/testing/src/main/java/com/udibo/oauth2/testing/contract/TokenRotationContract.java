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
 * @param <C> the application's client type
 * @param <U> the application's user type
 * @param <S> the store type
 */
public interface TokenRotationContract<
    C extends Client,
    U extends User,
    S extends AuthorizationCodeTokenStore<C, U> & RefreshTokenStore<C, U>> {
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
  S newStore(TokenRotationBarriers barriers) throws Exception;

  /**
   * A distinct client for {@code seq}.
   *
   * @param seq the sequence number
   * @return the client
   */
  C client(int seq);

  /**
   * A distinct user for {@code seq}.
   *
   * @param seq the sequence number
   * @return the user
   */
  U user(int seq);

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
  default @Nullable S openHandle(S store) throws Exception {
    return null;
  }

  /**
   * Closes a handle {@link #openHandle} opened. Does nothing by default.
   *
   * @param handle the handle
   * @throws Exception when it cannot be closed
   */
  default void closeHandle(S handle) throws Exception {}

  private Instant now() {
    return clock().instant();
  }

  private RefreshToken<C, U> member(String familyId) {
    Instant now = now();
    return RefreshToken.of(
            Token.<C, U>builder(Secret.of(UUID.randomUUID().toString()), client(1))
                .user(user(1))
                .accessTokenExpiresAt(now.plusSeconds(60))
                .build(),
            Secret.of(UUID.randomUUID().toString()))
        .withRefreshTokenExpiresAt(now.plusSeconds(600))
        .withFamily(familyId, now.minusSeconds(60));
  }

  private RefreshToken<C, U> savedMember(S store, String familyId) throws Exception {
    RefreshToken<C, U> token = member(familyId);
    store.saveRefreshToken(token);
    return token;
  }

  private List<RefreshToken<C, U>> live(S store, List<RefreshToken<C, U>> tokens) throws Exception {
    List<RefreshToken<C, U>> found = new ArrayList<>();
    for (RefreshToken<C, U> token : tokens) {
      if (store.getRefreshToken(token.refreshToken().expose()) != null
          || store.getToken(token.token().accessToken().expose()) != null) {
        found.add(token);
      }
    }
    return found;
  }

  private List<String> liveOf(S store, List<String> refreshTokens) throws Exception {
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
      S store,
      RefreshToken<C, U> parent,
      RefreshToken<C, U> next,
      java.util.concurrent.Callable<T> during)
      throws Exception {
    if (!rotateAwaitsBarrier()) {
      CompletableFuture<@Nullable RefreshToken<C, U>> rotation =
          Races.start(() -> store.rotate(parent, next)).result();
      CompletableFuture<T> other = Races.start(during).result();
      return List.of(HoldPoint.settle(rotation), HoldPoint.settle(other));
    }
    Hold hold = barrier.arm();
    CompletableFuture<@Nullable RefreshToken<C, U>> rotation =
        Races.start(() -> store.rotate(parent, next)).result();
    HoldPoint.untilHeld(hold, rotation, unheld());
    CompletableFuture<T> other = Races.start(during).result();
    HoldPoint.settledWithin(other, blockedAfter());
    hold.open();
    return List.of(HoldPoint.settle(rotation), HoldPoint.settle(other));
  }

  private void assertRevokedWhileRotating(
      List<Outcome<?>> outcomes,
      S store,
      RefreshToken<C, U> parent,
      RefreshToken<C, U> next,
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
    S store = newStore(new HoldPoint());
    String family = familyId();
    RefreshToken<C, U> parent = savedMember(store, family);
    RefreshToken<C, U> next = member(family);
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
    S store = newStore(barrier);
    String family = familyId();
    RefreshToken<C, U> parent = savedMember(store, family);
    RefreshToken<C, U> next = member(family);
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
    S store = newStore(barrier);
    String family = familyId();
    String code = "replayed-while-rotating";
    RefreshToken<C, U> member = member(family);
    RefreshToken<C, U> parent =
        member.withToken(member.token().toBuilder().code(Secret.of(code)).build());
    store.saveRefreshToken(parent);
    RefreshToken<C, U> next = member(family);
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
    S store = newStore(barrier);
    String family = familyId();
    RefreshToken<C, U> parent = savedMember(store, family);
    RefreshToken<C, U> next = member(family);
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
    S store = newStore(barrier);
    String family = familyId();
    RefreshToken<C, U> parent = savedMember(store, family);
    RefreshToken<C, U> next = member(family);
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
              @Nullable RefreshToken<C, U> tombstone = store.getRevokedRefreshToken(value);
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
    S store = newStore(new HoldPoint());
    String family = familyId();
    RefreshToken<C, U> parent = savedMember(store, family);
    RefreshToken<C, U> next = member(family);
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
    S store = newStore(new HoldPoint());
    String family = familyId();
    RefreshToken<C, U> parent = savedMember(store, family);
    List<RefreshToken<C, U>> successors = new ArrayList<>();
    for (int i = 0; i < CONCURRENT_CALLERS; i++) {
      successors.add(member(family));
    }
    List<@Nullable RefreshToken<C, U>> results =
        AuthRequestFixtures.race(CONCURRENT_CALLERS, i -> store.rotate(parent, successors.get(i)));
    assertEquals(
        1,
        AuthRequestFixtures.winners(results).size(),
        "rotate must claim its parent once, however many callers race");
    List<RefreshToken<C, U>> all = new ArrayList<>(successors);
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
    S store = newStore(barrier);
    String family = familyId();
    RefreshToken<C, U> parent = savedMember(store, family);
    RefreshToken<C, U> first = member(family);
    RefreshToken<C, U> second = member(family);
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
    S store = newStore(new HoldPoint());
    RefreshToken<C, U> parent = savedMember(store, familyId());
    CompletableFuture<@Nullable Void> held = new CompletableFuture<>();
    CompletableFuture<@Nullable Void> release = new CompletableFuture<>();
    int[] rotations = {0};
    Refresher<C, U> refresher =
        new Refresher<>(
            new ObservedRefreshTokenStore<>(store) {
              @Override
              public @Nullable RefreshToken<C, U> rotate(
                  RefreshToken<C, U> current, RefreshToken<C, U> next) throws Exception {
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
    CompletableFuture<IssuedToken<C, U>> first =
        Races.start(() -> refresher.refresh(parent.refreshToken().expose())).result();
    HoldPoint.untilHeld(
        new Hold(held, release), first, "the refresh grant settled without calling rotate");
    IssuedToken<C, U> second = refresher.refresh(parent.refreshToken().expose());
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
    S store = newStore(barrier);
    RefreshToken<C, U> parent = savedMember(store, familyId());
    Refresher<C, U> refresher = new Refresher<>(store, clock(), client(1));
    Hold hold = barrier.arm();
    CompletableFuture<IssuedToken<C, U>> first =
        Races.start(() -> refresher.refresh(parent.refreshToken().expose())).result();
    HoldPoint.untilHeld(hold, first, unheld());
    CompletableFuture<IssuedToken<C, U>> replay =
        Races.start(() -> refresher.refresh(parent.refreshToken().expose())).result();
    HoldPoint.settledWithin(replay, blockedAfter());
    hold.open();
    Outcome<IssuedToken<C, U>> firstOutcome = HoldPoint.settle(first);
    Outcome<IssuedToken<C, U>> replayOutcome = HoldPoint.settle(replay);
    assertNull(firstOutcome.failure(), "the held refresh failed: " + firstOutcome.failure());
    assertInvalidGrant(replayOutcome.failure());
    assertEquals(
        List.of(),
        refresher.reuseEvents,
        "a replay inside the claim-to-insert gap found no live successor and was taken for theft");
    List<String> candidates = new ArrayList<>(refresher.issued);
    candidates.add(0, parent.refreshToken().expose());
    IssuedToken<C, U> won = firstOutcome.value();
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
    S store = newStore(barrier);
    String family = familyId();
    String otherFamily = familyId();
    RefreshToken<C, U> parent = savedMember(store, family);
    RefreshToken<C, U> next = member(family);
    RefreshToken<C, U> otherParent = savedMember(store, otherFamily);
    RefreshToken<C, U> otherNext = member(otherFamily);
    if (!rotateAwaitsBarrier()) {
      CompletableFuture<@Nullable RefreshToken<C, U>> a =
          Races.start(() -> store.rotate(parent, next)).result();
      CompletableFuture<@Nullable RefreshToken<C, U>> b =
          Races.start(() -> store.rotate(otherParent, otherNext)).result();
      assertEquals(next.refreshToken().expose(), refreshValue(HoldPoint.settle(a).value()));
      assertEquals(otherNext.refreshToken().expose(), refreshValue(HoldPoint.settle(b).value()));
      return;
    }
    Hold hold = barrier.arm();
    CompletableFuture<@Nullable RefreshToken<C, U>> rotation =
        Races.start(() -> store.rotate(parent, next)).result();
    HoldPoint.untilHeld(hold, rotation, unheld());
    CompletableFuture<@Nullable RefreshToken<C, U>> other =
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
  default @Nullable RefreshToken<C, U> unpersistable(RefreshToken<C, U> member) {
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
    S store = newStore(new HoldPoint());
    String family = familyId();
    RefreshToken<C, U> parent = savedMember(store, family);
    RefreshToken<C, U> unpersistable = unpersistable(member(family));
    if (unpersistable == null) {
      abort("no unpersistable successor (unpersistable() answers null)");
      return;
    }
    Outcome<@Nullable RefreshToken<C, U>> outcome =
        HoldPoint.settle(Races.start(() -> store.rotate(parent, unpersistable)).result());
    if (!outcome.failed()) {
      assertNull(outcome.value());
    }
    assertNotNull(
        store.getRefreshToken(parent.refreshToken().expose()),
        "a failed rotation must not spend its parent");
    assertNull(store.getToken(unpersistable.token().accessToken().expose()));
    RefreshToken<C, U> retry = member(family);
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
    S store = newStore(barrier);
    String family = familyId();
    RefreshToken<C, U> parent = savedMember(store, family);
    RefreshToken<C, U> next = member(family);
    Hold hold = barrier.arm();
    CompletableFuture<@Nullable RefreshToken<C, U>> rotation =
        Races.start(() -> store.rotate(parent, next)).result();
    HoldPoint.untilHeld(hold, rotation, unheld());
    hold.fail(new IllegalStateException("forced insert failure"));
    Outcome<@Nullable RefreshToken<C, U>> outcome = HoldPoint.settle(rotation);
    if (!outcome.failed()) {
      assertNull(outcome.value());
    }
    assertNotNull(
        store.getRefreshToken(parent.refreshToken().expose()),
        "the claim and the insert are one step: a failed insert must leave the parent live");
    assertEquals(List.of(), live(store, List.of(next)));
    assertNull(store.getRevokedRefreshToken(next.refreshToken().expose()));
    RefreshToken<C, U> retry = member(family);
    assertEquals(
        retry.refreshToken().expose(),
        refreshValue(store.rotate(parent, retry)),
        "a failed rotation must release the family");
  }

  private S openOrAbort(S store) throws Exception {
    S handle = openHandle(store);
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
    S store = newStore(new HoldPoint());
    assumeTrue(openHandle(store) != null, "no openHandle");
    String family = familyId();
    RefreshToken<C, U> parent = member(family);
    S writer = openOrAbort(store);
    try {
      writer.saveRefreshToken(parent);
    } finally {
      closeHandle(writer);
    }
    RefreshToken<C, U> successor = member(family);
    S reader = openOrAbort(store);
    RefreshToken<C, U> rotated;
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
    S store = newStore(new HoldPoint());
    assumeTrue(openHandle(store) != null, "no openHandle");
    String family = familyId();
    RefreshToken<C, U> parent = member(family);
    S writer = openOrAbort(store);
    try {
      writer.saveRefreshToken(parent);
    } finally {
      closeHandle(writer);
    }
    List<RefreshToken<C, U>> successors = new ArrayList<>();
    List<S> handles = new ArrayList<>();
    try {
      for (int i = 0; i < CONCURRENT_CALLERS; i++) {
        successors.add(member(family));
        handles.add(openOrAbort(store));
      }
      List<@Nullable RefreshToken<C, U>> results =
          AuthRequestFixtures.race(
              CONCURRENT_CALLERS, i -> handles.get(i).rotate(parent, successors.get(i)));
      assertEquals(
          1,
          AuthRequestFixtures.winners(results).size(),
          "workers with their own connections rotating one refresh token at once must not each"
              + " mint a successor");
    } finally {
      for (S handle : handles) {
        closeHandle(handle);
      }
    }
    List<RefreshToken<C, U>> all = new ArrayList<>(successors);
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
    S store = newStore(new HoldPoint());
    org.junit.jupiter.api.Assumptions.assumeFalse(openHandle(store) != null, "openHandle given");
    abort("not run across independent handles: no openHandle");
  }
}
