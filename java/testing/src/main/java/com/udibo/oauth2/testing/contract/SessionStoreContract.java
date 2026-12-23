package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.udibo.oauth2.ClientToken;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.bff.RefreshLease;
import com.udibo.oauth2.bff.RefreshLockStore;
import com.udibo.oauth2.bff.SessionData;
import com.udibo.oauth2.bff.SessionStore;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code session-store} contract suite ({@code conformance/contracts/session-store.yaml}) for a
 * BFF {@link SessionStore}. Implement it in a test class and return a fresh, empty store from
 * {@link #newStore()}.
 *
 * <p>A store that is a {@link RefreshLockStore} also runs the lock checks; they are skipped for a
 * store without one. They use one store object, so they prove the lock's behavior, not that two
 * instances share it: point two store objects at one backend in a test of your own for that. The
 * lease checks prove a lease stops acting once its call releases the lock or another call holds it,
 * not that it stops when the lock expires: expire a lease in a test of your own. The suite does not
 * check that a stateful store's {@code update} refuses a missing session; test that yourself.
 */
public interface SessionStoreContract {
  /** The bound {@link #newBoundedStore(Duration)} is asked for. */
  Duration BOUND = Duration.ofSeconds(1);

  /**
   * A fresh, empty store for one test.
   *
   * @return the store under test
   * @throws Exception when the store cannot be built
   */
  SessionStore newStore() throws Exception;

  /**
   * Whether {@code destroy} makes {@code read} answer {@code null}. A stateless store, whose
   * destroy only clears the cookie in the response, returns {@code false}. {@code true} by default.
   *
   * @return whether destroy clears read
   */
  default boolean destroyClearsRead() {
    return true;
  }

  /**
   * A store bound to {@code maxAge}, or {@code null} for a store that enforces no bound. Supply it
   * whenever the store enforces one: the BFF trusts an advertised bound, so the suite fails a store
   * that advertises one without this factory, then waits the bound out and requires {@code read} to
   * stop answering the session.
   *
   * @param maxAge the bound, one second
   * @return the bounded store, or {@code null}
   * @throws Exception when the store cannot be built
   */
  default @Nullable SessionStore newBoundedStore(Duration maxAge) throws Exception {
    return null;
  }

  /**
   * A session for the suite, created now, whose refresh token is {@code refresh-1}.
   *
   * @return the session
   */
  static SessionData sampleSession() {
    return session("access-1", "refresh-1");
  }

  private static SessionData session(String access, String refresh) {
    Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
    ClientToken tokens =
        new ClientToken(
            Secret.of(access), "Bearer", Secret.of(refresh), null, null, now.plusSeconds(60));
    return SessionData.of(tokens, now).withUser(Map.of("sub", "u1"));
  }

  private static SessionData refreshedSession() {
    return session("access-2", "refresh-2");
  }

  private RefreshLockStore lockStore(SessionStore store) {
    assumeTrue(store instanceof RefreshLockStore, "the store does not implement RefreshLockStore");
    return (RefreshLockStore) store;
  }

  private static <T extends @Nullable Object> T settles(CompletableFuture<T> call, String message)
      throws Exception {
    try {
      return call.get(2, TimeUnit.SECONDS);
    } catch (java.util.concurrent.TimeoutException e) {
      throw new AssertionError(message, e);
    }
  }

  private static <T extends @Nullable Object> CompletableFuture<T> async(Callable<T> call) {
    CompletableFuture<T> future = new CompletableFuture<>();
    Thread.ofVirtual()
        .start(() -> {
          try {
            future.complete(call.call());
          } catch (Throwable e) {
            future.completeExceptionally(e);
          }
        });
    return future;
  }

  /**
   * A call the suite runs on another thread.
   *
   * @param <T> what it answers
   */
  @FunctionalInterface
  interface Callable<T extends @Nullable Object> {
    /**
     * Runs the call.
     *
     * @return the answer
     * @throws Exception on failure
     */
    T call() throws Exception;
  }

  private static Throwable cause(CompletableFuture<?> call) throws Exception {
    ExecutionException e = assertThrows(ExecutionException.class, () -> settles(call, "settles"));
    return java.util.Objects.requireNonNull(e.getCause());
  }

  private static void assertInvalidGrant(Throwable error) {
    OAuth2Exception e = assertInstanceOf(OAuth2Exception.class, error);
    assertEquals(ErrorCode.Standard.INVALID_GRANT.value(), e.code().value());
  }

  /**
   * Create returns a non-empty cookie value.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Create returns a non-empty cookie value"
          + " [contract:session-store/create-returns-non-empty-cookie]")
  default void createReturnsNonEmptyCookie() throws Exception {
    assertFalse(newStore().create(sampleSession()).isEmpty());
  }

  /**
   * Read returns null for an unknown cookie value.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Read returns null for an unknown cookie value"
          + " [contract:session-store/read-returns-null-unknown-cookie]")
  default void readReturnsNullUnknownCookie() throws Exception {
    assertNull(newStore().read("no-such-session"));
  }

  /**
   * Create and read round-trip the session data.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Create + read round-trips the session data"
          + " [contract:session-store/create-read-round-trips-session]")
  default void createReadRoundTripsSession() throws Exception {
    SessionStore store = newStore();
    SessionData original = sampleSession();
    SessionData fetched = store.read(store.create(original));
    assertNotNull(fetched, "read should return data for a created session");
    assertEquals("access-1", fetched.tokens().accessToken().expose());
    assertTrue(Secret.same(original.refreshToken(), fetched.refreshToken()));
    assertEquals(original.user(), fetched.user());
  }

  /**
   * Preserves createdAt, which carries the session's absolute age.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Preserves createdAt, which carries the session's absolute age"
          + " [contract:session-store/preserves-createdat-which-carries-sessions]")
  default void preservesCreatedAtWhichCarriesSessions() throws Exception {
    SessionStore store = newStore();
    SessionData original = sampleSession().withCreatedAt(Instant.parse("2026-01-01T00:00:00Z"));
    SessionData fetched = store.read(store.create(original));
    assertNotNull(fetched, "read should return data for a created session");
    assertEquals(
        original.createdAt(),
        fetched.createdAt(),
        "a store that drops createdAt opts its sessions out of the BFF's session max age, so they"
            + " never age out");
  }

  /**
   * Update reflects changes on a subsequent read.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Update reflects changes on subsequent read"
          + " [contract:session-store/update-reflects-changes-subsequent-read]")
  default void updateReflectsChangesSubsequentRead() throws Exception {
    SessionStore store = newStore();
    String value = store.create(sampleSession());
    String next =
        store.update(value, sampleSession().withUser(Map.of("sub", "u1", "role", "admin")));
    SessionData fetched = store.read(next);
    assertNotNull(fetched);
    assertEquals(Map.of("sub", "u1", "role", "admin"), fetched.user());
  }

  /**
   * Destroy removes the session.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("Destroy removes the session [contract:session-store/destroy-removes-session]")
  default void destroyRemovesSession() throws Exception {
    assumeTrue(destroyClearsRead(), "destroy does not clear read for this store");
    SessionStore store = newStore();
    String value = store.create(sampleSession());
    store.destroy(value);
    assertNull(store.read(value));
  }

  /**
   * Never advertises a max age without proving it enforces one.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Never advertises a max age without proving it enforces one"
          + " [contract:session-store/never-advertises-max-age-without]")
  default void neverAdvertisesMaxAgeWithout() throws Exception {
    Optional<Duration> advertised = SessionStore.maxAgeOf(newStore());
    assertFalse(
        advertised.isPresent() && newBoundedStore(BOUND) == null,
        "this store advertises a max age of "
            + advertised.orElse(Duration.ZERO)
            + ", which the BFF trusts when it refuses a session cookie that would expire before"
            + " the session does. Override newBoundedStore so the contract can prove the bound is"
            + " real.");
  }

  /**
   * WithRefreshLock runs one refresh of a session at a time.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "WithRefreshLock runs one refresh of a session at a time"
          + " [contract:session-store/withrefreshlock-runs-refresh-session-time]")
  default void withRefreshLockRunsRefreshSessionTime() throws Exception {
    RefreshLockStore locking = lockStore(newStore());
    String value = locking.create(sampleSession());
    CompletableFuture<@Nullable Void> firstStarted = new CompletableFuture<>();
    CompletableFuture<@Nullable Void> releaseFirst = new CompletableFuture<>();
    List<String> order = Collections.synchronizedList(new ArrayList<>());
    CompletableFuture<String> first =
        async(() ->
            locking.withRefreshLock(
                value,
                lease -> {
                  order.add("first started");
                  firstStarted.complete(null);
                  releaseFirst.get();
                  order.add("first settled");
                  return "first";
                }));
    settles(firstStarted, "withRefreshLock never ran a refresh on a session nobody else holds");
    CompletableFuture<String> second =
        async(() ->
            locking.withRefreshLock(
                value,
                lease -> {
                  order.add("second started");
                  return "second";
                }));
    Thread.sleep(100);
    assertEquals(
        List.of("first started"),
        List.copyOf(order),
        "a second refresh of one session started while the first still held the lock, so both"
            + " would spend the same refresh token");
    releaseFirst.complete(null);
    assertEquals("first", settles(first, "the first refresh never settled"));
    assertEquals(
        "second",
        settles(second, "the second refresh never ran after the first released the lock"));
    assertEquals(List.of("first started", "first settled", "second started"), List.copyOf(order));
  }

  /**
   * WithRefreshLock does not hold up another session's refresh.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "WithRefreshLock does not hold up another session's refresh"
          + " [contract:session-store/withrefreshlock-does-not-hold-up]")
  default void withRefreshLockDoesNotHoldUp() throws Exception {
    RefreshLockStore locking = lockStore(newStore());
    String held = locking.create(sampleSession());
    String other = locking.create(sampleSession());
    CompletableFuture<@Nullable Void> holding = new CompletableFuture<>();
    CompletableFuture<@Nullable Void> release = new CompletableFuture<>();
    CompletableFuture<@Nullable Void> holder =
        async(() ->
            locking.withRefreshLock(
                held,
                lease -> {
                  holding.complete(null);
                  return release.get();
                }));
    settles(holding, "withRefreshLock never ran a refresh on a session nobody else holds");
    assertEquals(
        "other",
        settles(
            async(() -> locking.withRefreshLock(other, lease -> "other")),
            "a refresh of one session waited on another session's lock"));
    release.complete(null);
    settles(holder, "the holder never settled");
  }

  /**
   * WithRefreshLock lets the refresh read and update the session it locks.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "WithRefreshLock lets the refresh read and update the session it locks"
          + " [contract:session-store/withrefreshlock-lets-refresh-read-update]")
  default void withRefreshLockLetsRefreshReadUpdate() throws Exception {
    RefreshLockStore locking = lockStore(newStore());
    String value = locking.create(sampleSession());
    SessionData fetched =
        settles(
            async(() ->
                locking.withRefreshLock(
                    value, lease -> locking.read(locking.update(value, refreshedSession())))),
            "read or update blocked inside withRefreshLock: the BFF reads and writes the session"
                + " while it holds the lock, so it would deadlock");
    assertNotNull(fetched);
    assertEquals("access-2", fetched.tokens().accessToken().expose());
    assertTrue(Secret.same(Secret.of("refresh-2"), fetched.refreshToken()));
  }

  /**
   * WithRefreshLock lets the refresh destroy the session it locks.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "WithRefreshLock lets the refresh destroy the session it locks"
          + " [contract:session-store/withrefreshlock-lets-refresh-destroy-session]")
  default void withRefreshLockLetsRefreshDestroySession() throws Exception {
    RefreshLockStore locking = lockStore(newStore());
    String value = locking.create(sampleSession());
    settles(
        async(() ->
            locking.withRefreshLock(
                value,
                lease -> {
                  locking.destroy(value);
                  return true;
                })),
        "destroy blocked inside withRefreshLock: the BFF destroys the session it locks when the"
            + " authorization server refuses the refresh, so it would deadlock");
  }

  /**
   * WithRefreshLock runs a refresh that was waiting when the holder threw.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "WithRefreshLock runs a refresh that was waiting when the holder threw"
          + " [contract:session-store/withrefreshlock-runs-refresh-was-waiting]")
  default void withRefreshLockRunsRefreshWasWaiting() throws Exception {
    RefreshLockStore locking = lockStore(newStore());
    String value = locking.create(sampleSession());
    IllegalStateException failure = new IllegalStateException("token endpoint unreachable");
    CompletableFuture<@Nullable Void> holding = new CompletableFuture<>();
    CompletableFuture<@Nullable Void> releaseFirst = new CompletableFuture<>();
    CompletableFuture<String> first =
        async(() ->
            locking.withRefreshLock(
                value,
                lease -> {
                  holding.complete(null);
                  releaseFirst.get();
                  throw failure;
                }));
    settles(holding, "withRefreshLock never ran a refresh on a session nobody else holds");
    CompletableFuture<String> waiting =
        async(() -> locking.withRefreshLock(value, lease -> "waiting"));
    releaseFirst.complete(null);
    assertSame(failure, cause(first));
    assertEquals(
        "waiting",
        settles(
            waiting,
            "a refresh queued behind one that threw never ran, so every request waiting on that"
                + " session hangs"),
        "a refresh queued behind one that threw must run, not inherit its error");
  }

  /**
   * WithRefreshLock releases the lock when the refresh throws.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "WithRefreshLock releases the lock when the refresh throws"
          + " [contract:session-store/withrefreshlock-releases-lock-refresh-throws]")
  default void withRefreshLockReleasesLockRefreshThrows() throws Exception {
    RefreshLockStore locking = lockStore(newStore());
    String value = locking.create(sampleSession());
    IllegalStateException failure = new IllegalStateException("token endpoint unreachable");
    assertSame(
        failure,
        assertThrows(
            IllegalStateException.class,
            () ->
                locking.withRefreshLock(
                    value,
                    lease -> {
                      throw failure;
                    })));
    assertEquals(
        "next",
        settles(
            async(() -> locking.withRefreshLock(value, lease -> "next")),
            "a refresh that threw kept the lock, so the session can never refresh again"));
  }

  /**
   * WithRefreshLock passes a lease that writes the session while the lock is held.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "WithRefreshLock passes a lease that writes the session while the lock is held"
          + " [contract:session-store/withrefreshlock-passes-lease-writes-session]")
  default void withRefreshLockPassesLeaseWritesSession() throws Exception {
    RefreshLockStore locking = lockStore(newStore());
    String value = locking.create(sampleSession());
    String next =
        settles(
            async(() -> locking.withRefreshLock(value, lease -> lease.update(refreshedSession()))),
            "a lease's update blocked on the lock its own call holds");
    SessionData fetched = locking.read(next);
    assertNotNull(fetched);
    assertTrue(Secret.same(Secret.of("refresh-2"), fetched.refreshToken()));
  }

  /**
   * WithRefreshLock's lease refuses to write or destroy once its call has settled.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "WithRefreshLock's lease refuses to write or destroy once its call has settled"
          + " [contract:session-store/withrefreshlocks-lease-refuses-write-or]")
  default void withRefreshLocksLeaseRefusesWriteOr() throws Exception {
    RefreshLockStore locking = lockStore(newStore());
    String value = locking.create(sampleSession());
    RefreshLease former = locking.withRefreshLock(value, lease -> lease);
    Exception refused = assertThrows(Exception.class, () -> former.update(refreshedSession()));
    assertInvalidGrant(refused);
    assertFalse(
        former.destroy(Secret.of("refresh-1")),
        "a holder whose lock was released destroyed the session");
    SessionData fetched = locking.read(value);
    assertNotNull(fetched);
    assertTrue(Secret.same(Secret.of("refresh-1"), fetched.refreshToken()));
  }

  /**
   * WithRefreshLock's lease cannot act while a later call holds the lock.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "WithRefreshLock's lease cannot act while a later call holds the lock"
          + " [contract:session-store/withrefreshlocks-lease-cannot-act-later]")
  default void withRefreshLocksLeaseCannotActLater() throws Exception {
    RefreshLockStore locking = lockStore(newStore());
    String value = locking.create(sampleSession());
    RefreshLease former = locking.withRefreshLock(value, lease -> lease);
    CompletableFuture<@Nullable Void> holding = new CompletableFuture<>();
    CompletableFuture<@Nullable Void> release = new CompletableFuture<>();
    CompletableFuture<String> holder =
        async(() ->
            locking.withRefreshLock(
                value,
                lease -> {
                  holding.complete(null);
                  release.get();
                  return lease.update(refreshedSession());
                }));
    settles(holding, "the second call never took the lock");
    Exception refusedWrite = assertThrows(Exception.class, () -> former.update(sampleSession()));
    boolean refusedDestroy = former.destroy(Secret.of("refresh-1"));
    release.complete(null);
    settles(holder, "the holder never settled");
    assertInvalidGrant(refusedWrite);
    assertFalse(refusedDestroy);
    SessionData fetched = locking.read(value);
    assertNotNull(fetched);
    assertTrue(
        Secret.same(Secret.of("refresh-2"), fetched.refreshToken()),
        "the current holder's write must stand");
  }

  /**
   * WithRefreshLock's lease destroys the session only while it stores the given refresh token.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "WithRefreshLock's lease destroys the session only while it stores the given refresh token"
          + " [contract:session-store/withrefreshlocks-lease-destroys-session-only]")
  default void withRefreshLocksLeaseDestroysSessionOnly() throws Exception {
    RefreshLockStore locking = lockStore(newStore());
    String value = locking.create(sampleSession());
    List<Boolean> results =
        locking.withRefreshLock(
            value,
            lease ->
                List.of(
                    lease.destroy(Secret.of("refresh-0")),
                    locking.read(value) != null,
                    lease.destroy(Secret.of("refresh-1"))));
    assertEquals(
        List.of(false, true, true),
        results,
        "a destroy for a refresh token the session no longer stores would end a session a peer"
            + " has just refreshed");
    assertNull(locking.read(value));
  }

  /**
   * WithRefreshLock's lease never restores a destroyed session.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "WithRefreshLock's lease never restores a destroyed session"
          + " [contract:session-store/withrefreshlocks-lease-never-restores-destroyed]")
  default void withRefreshLocksLeaseNeverRestoresDestroyed() throws Exception {
    RefreshLockStore locking = lockStore(newStore());
    String value = locking.create(sampleSession());
    Exception refused =
        locking.withRefreshLock(
            value,
            lease -> {
              locking.destroy(value);
              return assertThrows(Exception.class, () -> lease.update(refreshedSession()));
            });
    assertInvalidGrant(refused);
    assertNull(locking.read(value));
  }

  /**
   * Reports the max age it was built with.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Reports the max age it was built with, so a BFF can outlive it"
          + " [contract:session-store/reports-max-age-was-built]")
  default void reportsMaxAgeWasBuilt() throws Exception {
    SessionStore bounded = newBoundedStore(BOUND);
    assumeTrue(bounded != null, "the store enforces no max age");
    assertEquals(
        Optional.of(BOUND),
        SessionStore.maxAgeOf(bounded),
        "a store that hides its bound gets no divergence check from the BFF");
  }

  /**
   * Stops reading a session older than the max age it enforces.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Stops reading a session older than the max age it enforces"
          + " [contract:session-store/stops-reading-session-older-than]")
  default void stopsReadingSessionOlderThan() throws Exception {
    SessionStore bounded = newBoundedStore(BOUND);
    assumeTrue(bounded != null, "the store enforces no max age");
    String value = bounded.create(sampleSession());
    assertNotNull(bounded.read(value), "a session created moments ago must still read");
    Thread.sleep(BOUND.toMillis() + 500);
    assertNull(
        bounded.read(value),
        "a session past the store's own bound must stop reading, or a captured cookie outlives"
            + " the window the bound promises");
  }
}
