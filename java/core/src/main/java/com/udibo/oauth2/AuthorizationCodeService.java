package com.udibo.oauth2;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.jspecify.annotations.Nullable;

/**
 * Issues and stores authorization codes. {@link #generateCode} and {@link #expiresAt} have defaults
 * (a random UUID, and now plus {@link #lifetime()} on {@link #clock()}), so a store implements only
 * {@link #get}, {@link #save} and {@link #revoke}. {@code MemoryAuthorizationCodeService} in the
 * testing artifact is an in-memory one, and {@code AuthorizationCodeServiceContract} checks an
 * implementation.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface AuthorizationCodeService<TClient extends Client, TUser extends User> {
  /** {@link #lifetime()}'s default: 10 minutes. */
  Duration DEFAULT_LIFETIME = Duration.ofMinutes(10);

  /**
   * A new authorization code. Defaults to a random version 4 UUID.
   *
   * @param client the client
   * @param user the user
   * @param scope the authorized scope, or {@code null}
   * @return the code
   * @throws Exception when it cannot be generated
   */
  default String generateCode(TClient client, TUser user, @Nullable Scope scope) throws Exception {
    return UUID.randomUUID().toString();
  }

  /**
   * When a new code would expire. Defaults to now plus {@link #lifetime()}.
   *
   * @param client the client
   * @param user the user
   * @param scope the authorized scope, or {@code null}
   * @return the expiry
   * @throws Exception when it cannot be computed
   */
  default Instant expiresAt(TClient client, TUser user, @Nullable Scope scope) throws Exception {
    return clock().instant().plus(lifetime());
  }

  /**
   * How long the default {@link #expiresAt} keeps a code valid.
   *
   * @return the lifetime; {@link #DEFAULT_LIFETIME} by default
   */
  default Duration lifetime() {
    return DEFAULT_LIFETIME;
  }

  /**
   * The time source the default {@link #expiresAt} reads.
   *
   * @return the clock; the system clock by default
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  /**
   * The stored code.
   *
   * @param code the code, unauthenticated input
   * @return the code, or {@code null}
   * @throws Exception when the lookup fails
   */
  @Nullable AuthorizationCode<TClient, TUser> get(String code) throws Exception;

  /**
   * Stores a code, keeping its authentication context, resource and actor exactly: the
   * authorization code grant reads the code back after saving it and refuses one that lost them.
   * Key it by {@code code.code().expose()}, never by the {@link Secret}'s printed form.
   *
   * @param code the code
   * @return the stored code
   * @throws Exception when it cannot be stored
   */
  AuthorizationCode<TClient, TUser> save(AuthorizationCode<TClient, TUser> code) throws Exception;

  /**
   * Deletes a code, answering {@code true} only for the call that removed a live code and {@code
   * false} for every other: a code already revoked or never stored. Compare and delete atomically:
   * a store that reads then deletes in two steps lets two concurrent exchanges both claim one code.
   * In SQL this is a {@code DELETE ... WHERE code = ?} whose affected-row count is the answer.
   *
   * @param code the code
   * @return whether this call removed it
   * @throws Exception when the store fails
   */
  boolean revoke(String code) throws Exception;
}
