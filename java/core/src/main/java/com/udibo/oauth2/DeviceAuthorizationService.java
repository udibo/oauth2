package com.udibo.oauth2;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.jspecify.annotations.Nullable;

/**
 * Issues and stores device authorizations for the device authorization grant (RFC 8628). {@link
 * #generateDeviceCode}, {@link #generateUserCode} and {@link #expiresAt} have defaults, so a store
 * implements {@link #lifetime}, {@link #save}, the two lookups, {@link #approve}, {@link #deny},
 * {@link #updateLastPolled} and {@link #revoke}. {@code MemoryDeviceAuthorizationService} in the
 * testing artifact is an in-memory one, and {@code DeviceAuthorizationServiceContract} checks an
 * implementation.
 *
 * <p><strong>Methods that change an authorization take a {@link DeviceAuthorizationKey}</strong>,
 * naming it by either code. Each must resolve the same stored authorization, and {@link #revoke}
 * must drop both of its lookups, whichever code the key carries.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc8628">RFC 8628</a>
 */
public interface DeviceAuthorizationService<TClient extends Client, TUser extends User> {
  /** The memory service uses 30 minutes. RFC 8628 sets no default. */
  Duration DEFAULT_LIFETIME = Duration.ofMinutes(30);

  /** {@link #interval()}'s default: 5 seconds, RFC 8628 section 3.2's default. */
  Duration DEFAULT_INTERVAL = Duration.ofSeconds(5);

  /**
   * How long the default {@link #expiresAt} keeps new codes valid.
   *
   * @return the configured lifetime. Return {@link #DEFAULT_LIFETIME} to keep the earlier behavior.
   */
  Duration lifetime();

  /**
   * The least time between polls, copied onto each new authorization and returned to the device as
   * {@code interval}. The grant answers a faster poll with {@code slow_down} and adds 5 seconds to
   * that authorization's interval (RFC 8628 section 3.5).
   *
   * @return the interval; {@link #DEFAULT_INTERVAL} by default
   */
  default Duration interval() {
    return DEFAULT_INTERVAL;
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
   * A new device code: long and high-entropy, since the device polls with it. Defaults to a random
   * version 4 UUID.
   *
   * @param client the client
   * @param scope the requested scope, or {@code null}
   * @return the code
   * @throws Exception when it cannot be generated
   */
  default String generateDeviceCode(TClient client, @Nullable Scope scope) throws Exception {
    return UUID.randomUUID().toString();
  }

  /**
   * A new user code: short and easy to type. Defaults to eight characters in {@code XXXX-XXXX}
   * form, drawn from an alphabet without vowels or look-alike digits.
   *
   * @param client the client
   * @param scope the requested scope, or {@code null}
   * @return the code
   * @throws Exception when it cannot be generated
   */
  default String generateUserCode(TClient client, @Nullable Scope scope) throws Exception {
    return UserCodes.generate();
  }

  /**
   * When new codes would expire. Defaults to now plus {@link #lifetime()}.
   *
   * @param client the client
   * @param scope the requested scope, or {@code null}
   * @return the expiry
   * @throws Exception when it cannot be computed
   */
  default Instant expiresAt(TClient client, @Nullable Scope scope) throws Exception {
    return clock().instant().plus(lifetime());
  }

  /**
   * Stores a device authorization, findable by both of its codes. Key it by each code's {@code
   * expose()}, never by the {@link Secret}'s printed form.
   *
   * @param authorization the authorization
   * @return the stored authorization
   * @throws Exception when it cannot be stored
   */
  DeviceAuthorization<TClient, TUser> save(DeviceAuthorization<TClient, TUser> authorization)
      throws Exception;

  /**
   * The authorization a device code names, for the device's polls.
   *
   * @param deviceCode the device code, unauthenticated input
   * @return the authorization, or {@code null}
   * @throws Exception when the lookup fails
   */
  @Nullable DeviceAuthorization<TClient, TUser> getByDeviceCode(String deviceCode) throws Exception;

  /**
   * The authorization a user code names, for the verification page.
   *
   * @param userCode the user code, unauthenticated input
   * @return the authorization, or {@code null}
   * @throws Exception when the lookup fails
   */
  @Nullable DeviceAuthorization<TClient, TUser> getByUserCode(String userCode) throws Exception;

  /**
   * Marks a pending authorization approved by {@code user}.
   *
   * <p><strong>Approve only a pending authorization, in one conditional write.</strong> The record
   * must still be stored, unexpired, and neither approved nor denied; otherwise throw and change
   * nothing. In SQL this is an {@code UPDATE ... WHERE device_code = ? AND NOT authorized AND NOT
   * denied AND expires_at > now()} whose affected-row count decides. Never re-create a record that
   * is gone: the grant claims an authorization by revoking it, so an upsert here after the claim
   * makes the spent device code redeemable for a second token. A second approval must not re-bind
   * the device to another user. To withdraw an approval before the device claims it, call {@link
   * #revoke}.
   *
   * @param key the authorization
   * @param user the user who approved it
   * @param scope the approved scope, which may be narrower than the requested one, or {@code null}
   *     to keep the requested scope. The grant still passes the stored scope through the token
   *     store's accepted scope for this user when the device redeems the code.
   * @return the updated authorization
   * @throws Exception when the authorization is not pending, or the store fails
   */
  DeviceAuthorization<TClient, TUser> approve(
      DeviceAuthorizationKey key, TUser user, @Nullable Scope scope) throws Exception;

  /**
   * Marks a pending authorization denied. The precondition of {@link #approve} applies: deny only a
   * stored, unexpired authorization that is neither approved nor denied, in one conditional write,
   * and throw otherwise without re-creating it.
   *
   * @param key the authorization
   * @return the updated authorization
   * @throws Exception when the authorization is not pending, or the store fails
   */
  DeviceAuthorization<TClient, TUser> deny(DeviceAuthorizationKey key) throws Exception;

  /**
   * Records that the device polled now, storing its current polling interval, and returns the
   * updated record. The grant uses it to enforce {@code slow_down}.
   *
   * <p><strong>A failure here is re-classified by re-reading the device code.</strong> When this
   * throws, the grant asks {@link #getByDeviceCode} whether the record is still stored: gone means
   * a concurrent poll claimed it, and the caller is refused {@code invalid_grant}; still there
   * means the store failed, and the original error propagates. That read must therefore be at least
   * as fresh as the write that just failed: serve it from the primary, never a replica that can
   * lag, or a transient write failure tells a legitimate device its code was already used, which
   * RFC 8628 section 3.5 makes terminal.
   *
   * @param key the authorization
   * @param interval the interval the next poll is held to
   * @return the updated authorization
   * @throws Exception when the authorization is not stored, or the store fails
   */
  DeviceAuthorization<TClient, TUser> updateLastPolled(
      DeviceAuthorizationKey key, Duration interval) throws Exception;

  /**
   * Deletes an authorization named by either code, answering {@code true} only for the call that
   * removed a live authorization and {@code false} for every other: one already revoked, expired or
   * never stored. <strong>Compare and delete atomically</strong>: callers build single-use checks
   * on the answer, so a revoke that reads then deletes in two steps answers true to every
   * overlapping caller. In SQL this is a {@code DELETE ... WHERE device_code = ?} (or {@code
   * user_code}) whose affected-row count is the answer.
   *
   * <p><strong>The authorization must become unreachable by both codes.</strong> A verification
   * page revokes by user code to cancel a request; if that leaves the device-code entry behind, the
   * device's next poll still redeems the cancelled, possibly approved, authorization.
   *
   * @param key the authorization
   * @return whether this call removed it
   * @throws Exception when the store fails
   */
  boolean revoke(DeviceAuthorizationKey key) throws Exception;
}
