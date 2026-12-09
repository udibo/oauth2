package com.udibo.oauth2.testing;

import com.udibo.oauth2.AuthorizationCode;
import com.udibo.oauth2.AuthorizationCodeService;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.User;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.jspecify.annotations.Nullable;

/**
 * An in-memory {@link AuthorizationCodeService}, keyed by the exposed code. {@link #revoke} removes
 * atomically, so exactly one concurrent caller claims a code. For tests and examples only.
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public final class MemoryAuthorizationCodeService<C extends Client, U extends User>
    implements AuthorizationCodeService<C, U> {
  private final Map<String, AuthorizationCode<C, U>> codes = new ConcurrentHashMap<>();
  private final Clock clock;
  private final Duration lifetime;

  private MemoryAuthorizationCodeService(Clock clock, Duration lifetime) {
    this.clock = clock;
    this.lifetime = lifetime;
  }

  /**
   * Creates an empty service on the system clock with the default lifetime.
   *
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the service
   */
  public static <C extends Client, U extends User> MemoryAuthorizationCodeService<C, U> create() {
    return create(Clock.systemUTC(), DEFAULT_LIFETIME);
  }

  /**
   * Creates an empty service.
   *
   * @param clock the clock new codes' expiry reads
   * @param lifetime how long a new code stays valid; positive
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the service
   */
  public static <C extends Client, U extends User> MemoryAuthorizationCodeService<C, U> create(
      Clock clock, Duration lifetime) {
    if (lifetime.isNegative() || lifetime.isZero()) {
      throw new IllegalArgumentException("lifetime must be positive");
    }
    return new MemoryAuthorizationCodeService<>(clock, lifetime);
  }

  @Override
  public Duration lifetime() {
    return lifetime;
  }

  @Override
  public Clock clock() {
    return clock;
  }

  @Override
  public @Nullable AuthorizationCode<C, U> get(String code) {
    return codes.get(code);
  }

  @Override
  public AuthorizationCode<C, U> save(AuthorizationCode<C, U> code) {
    codes.put(code.code().expose(), code);
    return code;
  }

  @Override
  public boolean revoke(String code) {
    return codes.remove(code) != null;
  }
}
