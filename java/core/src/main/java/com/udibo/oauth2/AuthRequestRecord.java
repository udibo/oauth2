package com.udibo.oauth2;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What a client keeps between the authorization redirect and the callback, under the request's
 * {@code state}: the PKCE verifier and the facts the callback checks.
 *
 * <p>A storage returns every field as it was stored. {@link #maxAge()} keeps its three states apart
 * ({@code spec/presence.yaml}): {@link Presence#ofNull()} records a request that carried no {@code
 * max_age}, and {@link Presence#absent()} a record from a release that did not record it.
 *
 * <p>{@code toString} prints the secrets as {@link Secret#PLACEHOLDER}.
 *
 * @param codeVerifier the PKCE code verifier paired with the {@code code_challenge} sent to
 *     authorize
 * @param returnTo the application URL to go to after the callback, or {@code null}
 * @param scope the scope requested, space-delimited, or {@code null}
 * @param maxAge the {@code max_age} the request carried, in seconds
 * @param scopeForwarded whether the browser chose the request's scope, or {@code null} when not
 *     recorded
 * @param replacesSession the session the callback ends when it opens the new one, or {@code null}
 * @param createdAt when the request was created
 */
public record AuthRequestRecord(
    Secret codeVerifier,
    @Nullable String returnTo,
    @Nullable String scope,
    Presence<Long> maxAge,
    @Nullable Boolean scopeForwarded,
    @Nullable Secret replacesSession,
    Instant createdAt) {
  /** How long a record lives after {@link #createdAt()}: ten minutes. */
  public static final Duration LIFETIME = Duration.ofMinutes(10);

  /** Checks the required fields and that a recorded {@code max_age} is not negative. */
  public AuthRequestRecord {
    Objects.requireNonNull(codeVerifier, "codeVerifier");
    Objects.requireNonNull(maxAge, "maxAge");
    Objects.requireNonNull(createdAt, "createdAt");
    if (maxAge instanceof Presence.Value<Long> value && value.value() < 0) {
      throw new IllegalArgumentException("maxAge must not be negative");
    }
  }

  /**
   * A record with only a verifier and a creation time; the other fields are absent.
   *
   * @param codeVerifier the PKCE code verifier
   * @param createdAt when the request was created
   * @return the record
   */
  public static AuthRequestRecord of(Secret codeVerifier, Instant createdAt) {
    return new AuthRequestRecord(
        codeVerifier, null, null, Presence.absent(), null, null, createdAt);
  }

  /**
   * When the record stops being redeemable: {@link #LIFETIME} after {@link #createdAt()}.
   *
   * @return the expiry
   */
  public Instant expiresAt() {
    return createdAt.plus(LIFETIME);
  }

  /**
   * Whether the record is redeemable at {@code now}: not created in the future and not expired.
   *
   * @param now the current time
   * @return whether the record is live
   */
  public boolean isLive(Instant now) {
    return !now.isBefore(createdAt) && now.isBefore(expiresAt());
  }

  /**
   * Whether two records hold the same fields, comparing secrets by value in constant time. A
   * record's own {@code equals} compares secrets by identity.
   *
   * @param other the record to compare with
   * @return whether every field matches
   */
  public boolean sameAs(AuthRequestRecord other) {
    return Secret.same(codeVerifier, other.codeVerifier)
        && Objects.equals(returnTo, other.returnTo)
        && Objects.equals(scope, other.scope)
        && maxAge.equals(other.maxAge)
        && Objects.equals(scopeForwarded, other.scopeForwarded)
        && Secret.same(replacesSession, other.replacesSession)
        && createdAt.equals(other.createdAt);
  }
}
