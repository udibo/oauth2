package com.udibo.oauth2.bff;

import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.Secret;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * An in-memory, stateful {@link SessionStore}: the cookie holds a random id and the data lives in
 * this object, lost when the process stops. For one process, tests and development; use a
 * persistent store in production.
 *
 * <p>It is a {@link RefreshLockStore} and a {@link BackchannelLogoutStore}. By default its refresh
 * lock never expires and a waiter waits until it is released, which is right for one process: a
 * holder cannot die without the store. The lock is held across the refresh only as a record in this
 * store, never as a Java lock, so {@code read}, {@code update} and {@code destroy} never wait on a
 * refresh. Since the library starts no threads, a lease is not renewed while its refresh runs: set
 * {@link Builder#refreshLease(Duration)} longer than the longest refresh.
 */
public final class MemorySessionStore implements RefreshLockStore, BackchannelLogoutStore {
  private final ReentrantLock lock = new ReentrantLock();
  private final Condition released = lock.newCondition();
  private final Map<String, SessionData> sessions = new HashMap<>();
  private final Map<String, Lease> leases = new HashMap<>();
  private final @Nullable Duration leaseDuration;
  private final @Nullable Duration lockWait;
  private final Clock clock;

  /** One call's hold on a session's refresh lock. */
  private static final class Lease {
    private final @Nullable Instant expiresAt;

    Lease(@Nullable Instant expiresAt) {
      this.expiresAt = expiresAt;
    }
  }

  private MemorySessionStore(Builder builder) {
    this.leaseDuration = builder.leaseDuration;
    this.lockWait = builder.lockWait;
    this.clock = builder.clock;
  }

  /**
   * An empty store on the system clock whose refresh lock never expires.
   *
   * @return the store
   */
  public static MemorySessionStore create() {
    return builder().build();
  }

  /**
   * A builder for a store with a lease, a lock wait or another clock.
   *
   * @return the builder
   */
  public static Builder builder() {
    return new Builder();
  }

  /** Builds a {@link MemorySessionStore}. */
  public static final class Builder {
    private @Nullable Duration leaseDuration;
    private @Nullable Duration lockWait;
    private Clock clock = Clock.systemUTC();

    private Builder() {}

    /**
     * How long a {@code withRefreshLock} call holds the lock. Once it lapses another call may take
     * the lock, and the lapsed lease's {@code update} and {@code destroy} are refused. Defaults to
     * no expiry; set it in tests that model an instance losing its lock mid-refresh.
     *
     * @param lease the lease, longer than zero
     * @return this builder
     * @throws IllegalArgumentException when {@code lease} is not longer than zero
     */
    public Builder refreshLease(Duration lease) {
      this.leaseDuration = positive(lease, "refreshLease");
      return this;
    }

    /**
     * How long {@code withRefreshLock} waits for a lock another call holds before it throws a
     * {@link TimeoutException}. Defaults to waiting until the lock is released or expires.
     *
     * @param wait the wait, longer than zero
     * @return this builder
     * @throws IllegalArgumentException when {@code wait} is not longer than zero
     */
    public Builder refreshLockWait(Duration wait) {
      this.lockWait = positive(wait, "refreshLockWait");
      return this;
    }

    /**
     * The clock leases and the lock wait are measured on. Defaults to the system clock.
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock");
      return this;
    }

    /**
     * Builds the store.
     *
     * @return the store
     */
    public MemorySessionStore build() {
      return new MemorySessionStore(this);
    }

    private static Duration positive(Duration value, String name) {
      if (value.isNegative() || value.isZero()) {
        throw new IllegalArgumentException(
            name + " must be longer than zero; leave it unset for no limit");
      }
      return value;
    }
  }

  /**
   * Stores the session under a fresh random id.
   *
   * @param data the session
   * @return the id, as the cookie value
   */
  @Override
  public String create(SessionData data) {
    Objects.requireNonNull(data, "data");
    String id = UUID.randomUUID().toString();
    lock.lock();
    try {
      sessions.put(id, data);
    } finally {
      lock.unlock();
    }
    return id;
  }

  @Override
  public @Nullable SessionData read(String cookieValue) {
    lock.lock();
    try {
      return sessions.get(cookieValue);
    } finally {
      lock.unlock();
    }
  }

  /**
   * Replaces the stored data in place; the cookie value is unchanged.
   *
   * @throws OAuth2Exception {@code invalid_grant} when no session has this id
   */
  @Override
  public String update(String cookieValue, SessionData data) {
    Objects.requireNonNull(data, "data");
    lock.lock();
    try {
      if (!sessions.containsKey(cookieValue)) {
        throw inactive("session is no longer active");
      }
      sessions.put(cookieValue, data);
      return cookieValue;
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void destroy(String cookieValue) {
    lock.lock();
    try {
      sessions.remove(cookieValue);
    } finally {
      lock.unlock();
    }
  }

  /**
   * Runs {@code refresh} once no other call holds the session's lock. Calls for other sessions run
   * alongside.
   *
   * @throws TimeoutException when the lock stays held past {@link Builder#refreshLockWait}
   * @throws InterruptedException when the thread is interrupted while it waits
   */
  @Override
  public <T extends @Nullable Object> T withRefreshLock(
      String cookieValue, LockedRefresh<T> refresh) throws Exception {
    Lease lease = acquire(cookieValue);
    try {
      return refresh.run(fence(cookieValue, lease));
    } finally {
      lock.lock();
      try {
        if (leases.get(cookieValue) == lease) {
          leases.remove(cookieValue);
        }
        released.signalAll();
      } finally {
        lock.unlock();
      }
    }
  }

  private Lease acquire(String cookieValue) throws InterruptedException, TimeoutException {
    lock.lockInterruptibly();
    try {
      Instant deadline = lockWait == null ? null : plus(clock.instant(), lockWait);
      while (true) {
        Instant now = clock.instant();
        Lease held = leases.get(cookieValue);
        if (held == null || (held.expiresAt != null && !held.expiresAt.isAfter(now))) {
          Lease lease = new Lease(leaseDuration == null ? null : plus(now, leaseDuration));
          leases.put(cookieValue, lease);
          return lease;
        }
        if (deadline != null && !now.isBefore(deadline)) {
          throw new TimeoutException("timed out waiting for the session's refresh lock");
        }
        Instant until = earliest(held.expiresAt, deadline);
        if (until == null) {
          released.await();
        } else {
          released.await(nanosBetween(now, until), TimeUnit.NANOSECONDS);
        }
      }
    } finally {
      lock.unlock();
    }
  }

  private boolean holds(String cookieValue, Lease lease) {
    return leases.get(cookieValue) == lease
        && (lease.expiresAt == null || lease.expiresAt.isAfter(clock.instant()));
  }

  private RefreshLease fence(String cookieValue, Lease lease) {
    return new RefreshLease() {
      @Override
      public String update(SessionData data) {
        lock.lock();
        try {
          if (!holds(cookieValue, lease)) {
            throw inactive("the session's refresh lock was lost");
          }
          return MemorySessionStore.this.update(cookieValue, data);
        } finally {
          lock.unlock();
        }
      }

      @Override
      public boolean destroy(Secret refreshToken) {
        lock.lock();
        try {
          SessionData session = sessions.get(cookieValue);
          if (session == null
              || !Secret.same(session.refreshToken(), refreshToken)
              || !holds(cookieValue, lease)) {
            return false;
          }
          sessions.remove(cookieValue);
          return true;
        } finally {
          lock.unlock();
        }
      }
    };
  }

  /**
   * Destroys the sessions a validated logout token targets: those with its {@code sid} when given,
   * otherwise every session whose user claims carry its {@code sub}.
   */
  @Override
  public long destroyByLogout(LogoutCriteria criteria) {
    String sub = criteria.sub();
    String sid = criteria.sid();
    long destroyed = 0;
    lock.lock();
    try {
      Iterator<SessionData> it = sessions.values().iterator();
      while (it.hasNext()) {
        SessionData data = it.next();
        Map<String, @Nullable Object> user = data.user();
        boolean match =
            sid != null
                ? sid.equals(data.sid())
                : sub != null && user != null && sub.equals(user.get("sub"));
        if (match) {
          it.remove();
          destroyed++;
        }
      }
    } finally {
      lock.unlock();
    }
    return destroyed;
  }

  /**
   * A summary without session data.
   *
   * @return the summary
   */
  @Override
  public String toString() {
    return "MemorySessionStore[leases=" + (leaseDuration == null ? "none" : leaseDuration) + "]";
  }

  private static OAuth2Exception inactive(String description) {
    return OAuth2Exception.of(ErrorCode.Standard.INVALID_GRANT, description);
  }

  private static Instant plus(Instant at, Duration amount) {
    try {
      return at.plus(amount);
    } catch (DateTimeException | ArithmeticException e) {
      return Instant.MAX;
    }
  }

  private static @Nullable Instant earliest(@Nullable Instant a, @Nullable Instant b) {
    if (a == null) {
      return b;
    }
    return b == null || a.isBefore(b) ? a : b;
  }

  private static long nanosBetween(Instant from, Instant to) {
    try {
      return Math.max(1, Duration.between(from, to).toNanos());
    } catch (ArithmeticException e) {
      return Long.MAX_VALUE;
    }
  }
}
