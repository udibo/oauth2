package com.udibo.oauth2.testing;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.DeviceAuthorization;
import com.udibo.oauth2.DeviceAuthorizationKey;
import com.udibo.oauth2.DeviceAuthorizationService;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.User;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * An in-memory {@link DeviceAuthorizationService}. One lock covers both lookups, so approve, deny
 * and revoke are each one conditional step, and exactly one concurrent caller claims an
 * authorization. A record read by device code carries an empty user code, and one read by user code
 * an empty device code, as from a store that keeps only code digests. For tests and examples only.
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public final class MemoryDeviceAuthorizationService<C extends Client, U extends User>
    implements DeviceAuthorizationService<C, U> {
  private final ReentrantLock lock = new ReentrantLock();
  private final Map<String, Entry<C, U>> byDeviceCode = new HashMap<>();
  private final Map<String, Entry<C, U>> byUserCode = new HashMap<>();
  private final Clock clock;
  private final Duration lifetime;
  private final Duration interval;

  private static final class Entry<C extends Client, U extends User> {
    private DeviceAuthorization<C, U> authorization;

    private Entry(DeviceAuthorization<C, U> authorization) {
      this.authorization = authorization;
    }
  }

  private MemoryDeviceAuthorizationService(Clock clock, Duration lifetime, Duration interval) {
    this.clock = clock;
    this.lifetime = lifetime;
    this.interval = interval;
  }

  /**
   * Creates an empty service on the system clock with the default lifetime and interval.
   *
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the service
   */
  public static <C extends Client, U extends User> MemoryDeviceAuthorizationService<C, U> create() {
    return create(Clock.systemUTC(), DEFAULT_LIFETIME, DEFAULT_INTERVAL);
  }

  /**
   * Creates an empty service.
   *
   * @param clock the clock expiry and poll times read
   * @param lifetime how long new codes stay valid; positive
   * @param interval the least time between polls; not negative
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the service
   */
  public static <C extends Client, U extends User> MemoryDeviceAuthorizationService<C, U> create(
      Clock clock, Duration lifetime, Duration interval) {
    if (lifetime.isNegative() || lifetime.isZero()) {
      throw new IllegalArgumentException("lifetime must be positive");
    }
    if (interval.isNegative()) {
      throw new IllegalArgumentException("interval must not be negative");
    }
    return new MemoryDeviceAuthorizationService<>(clock, lifetime, interval);
  }

  @Override
  public Duration lifetime() {
    return lifetime;
  }

  @Override
  public Duration interval() {
    return interval;
  }

  @Override
  public Clock clock() {
    return clock;
  }

  @Override
  public DeviceAuthorization<C, U> save(DeviceAuthorization<C, U> authorization) {
    Entry<C, U> entry = new Entry<>(authorization);
    lock.lock();
    try {
      byDeviceCode.put(authorization.deviceCode().expose(), entry);
      byUserCode.put(authorization.userCode().expose(), entry);
    } finally {
      lock.unlock();
    }
    return authorization;
  }

  @Override
  public @Nullable DeviceAuthorization<C, U> getByDeviceCode(String deviceCode) {
    if (Secret.isPlaceholder(deviceCode)) {
      return null;
    }
    return read(new DeviceAuthorizationKey.DeviceCode(Secret.of(deviceCode)));
  }

  @Override
  public @Nullable DeviceAuthorization<C, U> getByUserCode(String userCode) {
    if (Secret.isPlaceholder(userCode)) {
      return null;
    }
    return read(new DeviceAuthorizationKey.UserCode(Secret.of(userCode)));
  }

  @Override
  public DeviceAuthorization<C, U> approve(
      DeviceAuthorizationKey key, U user, @Nullable Scope scope) {
    return decide(
        key,
        "approve",
        a -> {
          DeviceAuthorization.Builder<C, U> b = a.toBuilder().authorized(true).user(user);
          if (scope != null) {
            b.scope(scope);
          }
          return b.build();
        });
  }

  @Override
  public DeviceAuthorization<C, U> deny(DeviceAuthorizationKey key) {
    return decide(key, "deny", a -> a.toBuilder().denied(true).build());
  }

  @Override
  public DeviceAuthorization<C, U> updateLastPolled(DeviceAuthorizationKey key, Duration interval) {
    lock.lock();
    try {
      Entry<C, U> entry = find(key);
      if (entry == null) {
        throw new IllegalStateException("updateLastPolled: device authorization not found");
      }
      entry.authorization =
          entry.authorization.toBuilder().lastPolled(clock.instant()).interval(interval).build();
      return view(entry.authorization, key);
    } finally {
      lock.unlock();
    }
  }

  @Override
  public boolean revoke(DeviceAuthorizationKey key) {
    lock.lock();
    try {
      Entry<C, U> entry = find(key);
      if (entry == null) {
        return false;
      }
      byDeviceCode.remove(entry.authorization.deviceCode().expose());
      byUserCode.remove(entry.authorization.userCode().expose());
      return true;
    } finally {
      lock.unlock();
    }
  }

  private interface Decision<C extends Client, U extends User> {
    DeviceAuthorization<C, U> apply(DeviceAuthorization<C, U> pending);
  }

  private DeviceAuthorization<C, U> decide(
      DeviceAuthorizationKey key, String method, Decision<C, U> decision) {
    lock.lock();
    try {
      Entry<C, U> entry = find(key);
      if (entry == null) {
        throw new IllegalStateException(method + ": device authorization not found");
      }
      DeviceAuthorization<C, U> current = entry.authorization;
      if (current.authorized() || current.denied()) {
        throw new IllegalStateException(method + ": device authorization already decided");
      }
      if (!clock.instant().isBefore(current.expiresAt())) {
        throw new IllegalStateException(method + ": device authorization expired");
      }
      entry.authorization = decision.apply(current);
      return view(entry.authorization, key);
    } finally {
      lock.unlock();
    }
  }

  private @Nullable DeviceAuthorization<C, U> read(DeviceAuthorizationKey key) {
    lock.lock();
    try {
      Entry<C, U> entry = find(key);
      return entry == null ? null : view(entry.authorization, key);
    } finally {
      lock.unlock();
    }
  }

  private @Nullable Entry<C, U> find(DeviceAuthorizationKey key) {
    return switch (key) {
      case DeviceAuthorizationKey.DeviceCode d -> byDeviceCode.get(d.deviceCode().expose());
      case DeviceAuthorizationKey.UserCode u -> byUserCode.get(u.userCode().expose());
    };
  }

  // A record read by one code carries only that code, as from a digest-keyed store.
  private DeviceAuthorization<C, U> view(
      DeviceAuthorization<C, U> stored, DeviceAuthorizationKey key) {
    return switch (key) {
      case DeviceAuthorizationKey.DeviceCode d ->
          stored.toBuilder().deviceCode(d.deviceCode()).userCode(Secret.of("")).build();
      case DeviceAuthorizationKey.UserCode u ->
          stored.toBuilder().deviceCode(Secret.of("")).userCode(u.userCode()).build();
    };
  }
}
