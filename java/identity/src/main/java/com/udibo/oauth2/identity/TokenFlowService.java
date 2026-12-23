package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Crypto;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * Mints and redeems single-use URL tokens (email verification, password reset, account unlock,
 * sign-in links) over an app-owned {@link TokenFlowStore}. Tokens are 256-bit random values; only
 * their SHA-256 hashes are stored.
 */
public final class TokenFlowService {
  private final TokenFlowStore store;
  private final Clock clock;

  /**
   * A service over a store with the system clock.
   *
   * @param store the app-owned storage
   */
  public TokenFlowService(TokenFlowStore store) {
    this(store, Clock.systemUTC());
  }

  /**
   * A service over a store.
   *
   * @param store the app-owned storage
   * @param clock the clock for expiry
   */
  public TokenFlowService(TokenFlowStore store, Clock clock) {
    this.store = Objects.requireNonNull(store, "store");
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  /**
   * Drops every pending token for {@code (purpose, subject)}, such as after the email changes.
   *
   * @param purpose the purpose
   * @param subject the subject
   * @throws Exception when the store fails
   */
  public void invalidate(String purpose, String subject) throws Exception {
    store.deleteBySubject(purpose, subject);
  }

  /**
   * Mints a token.
   *
   * @param purpose what it is for
   * @param subject who it is for
   * @param data extra data to bind, or {@code null}
   * @param ttl how long it lives; positive
   * @param invalidateExisting whether to replace the pair's pending tokens atomically
   * @return the raw token and its expiry
   * @throws Exception when the store fails
   */
  public CreatedToken create(
      String purpose,
      String subject,
      @Nullable Map<String, Object> data,
      Duration ttl,
      boolean invalidateExisting)
      throws Exception {
    if (ttl.isNegative() || ttl.isZero()) {
      throw new IllegalArgumentException("ttl must be positive, got " + ttl);
    }
    String token = Crypto.randomToken();
    Instant now = clock.instant();
    Instant expiresAt = now.plus(ttl);
    TokenFlowRecord record =
        new TokenFlowRecord(Crypto.sha256Hex(token), purpose, subject, data, expiresAt, null, now);
    if (invalidateExisting) {
      store.replacePending(record);
    } else {
      store.save(record);
    }
    return new CreatedToken(Secret.of(token), expiresAt);
  }

  /**
   * Checks a token without spending it.
   *
   * @param purpose the purpose it must have
   * @param token the presented token, or {@code null}
   * @return the subject and data when valid
   * @throws Exception when the store fails
   */
  public Optional<ResolvedToken> validate(String purpose, @Nullable String token) throws Exception {
    return inspect(purpose, token) instanceof TokenStatus.Valid valid
        ? Optional.of(new ResolvedToken(valid.subject(), valid.data()))
        : Optional.empty();
  }

  /**
   * Redeems a token once: answers its subject and data only to the caller that stamped it consumed.
   *
   * @param purpose the purpose it must have
   * @param token the presented token, or {@code null}
   * @return the subject and data when this call redeemed it
   * @throws Exception when the store fails
   */
  public Optional<ResolvedToken> consume(String purpose, @Nullable String token) throws Exception {
    String text = presented(token);
    if (text == null) {
      return Optional.empty();
    }
    String tokenHash = Crypto.sha256Hex(text);
    if (!(statusOf(store.get(tokenHash), purpose) instanceof TokenStatus.Valid valid)) {
      return Optional.empty();
    }
    if (!store.markConsumed(tokenHash, clock.instant())) {
      return Optional.empty();
    }
    return Optional.of(new ResolvedToken(valid.subject(), valid.data()));
  }

  /**
   * Reports a token's state without spending it, so a UI can tell an expired or used link from a
   * bad one.
   *
   * @param purpose the purpose it must have
   * @param token the presented token, or {@code null}
   * @return the status
   * @throws Exception when the store fails
   */
  public TokenStatus inspect(String purpose, @Nullable String token) throws Exception {
    String text = presented(token);
    if (text == null) {
      return new TokenStatus.Invalid();
    }
    return statusOf(store.get(Crypto.sha256Hex(text)), purpose);
  }

  private static @Nullable String presented(@Nullable String token) {
    return token == null || Secret.isPlaceholder(token) ? null : token;
  }

  private TokenStatus statusOf(Optional<TokenFlowRecord> found, String purpose) {
    if (found.isEmpty() || !found.get().purpose().equals(purpose)) {
      return new TokenStatus.Invalid();
    }
    TokenFlowRecord record = found.get();
    if (record.consumedAt() != null) {
      return new TokenStatus.Consumed();
    }
    if (!record.expiresAt().isAfter(clock.instant())) {
      return new TokenStatus.Expired();
    }
    return new TokenStatus.Valid(record.subject(), record.data());
  }
}
