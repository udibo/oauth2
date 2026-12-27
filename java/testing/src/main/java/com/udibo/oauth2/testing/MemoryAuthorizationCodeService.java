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
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public final class MemoryAuthorizationCodeService<TClient extends Client, TUser extends User>
    implements AuthorizationCodeService<TClient, TUser> {
  private final Map<String, AuthorizationCode<TClient, TUser>> codes = new ConcurrentHashMap<>();
  private final Clock clock;
  private final Duration lifetime;

  private MemoryAuthorizationCodeService(Clock clock, Duration lifetime) {
    this.clock = clock;
    this.lifetime = lifetime;
  }

  /**
   * Creates an empty service on the system clock with the default lifetime.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the service
   */
  public static <TClient extends Client, TUser extends User>
      MemoryAuthorizationCodeService<TClient, TUser> create() {
    return create(Clock.systemUTC(), DEFAULT_LIFETIME);
  }

  /**
   * Creates an empty service.
   *
   * @param clock the clock new codes' expiry reads
   * @param lifetime how long a new code stays valid; positive
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the service
   */
  public static <TClient extends Client, TUser extends User>
      MemoryAuthorizationCodeService<TClient, TUser> create(Clock clock, Duration lifetime) {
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
  public @Nullable AuthorizationCode<TClient, TUser> get(String code) {
    return codes.get(code);
  }

  @Override
  public AuthorizationCode<TClient, TUser> save(AuthorizationCode<TClient, TUser> code) {
    codes.put(code.code().expose(), code);
    return code;
  }

  @Override
  public boolean revoke(String code) {
    return codes.remove(code) != null;
  }
}
