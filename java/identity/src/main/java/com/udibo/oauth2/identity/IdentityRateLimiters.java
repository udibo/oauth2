package com.udibo.oauth2.identity;

import org.jspecify.annotations.Nullable;

/**
 * Per-flow rate limiter overrides for the identity service. Each unset entry falls back to the
 * service's default limiter. Limiters can share one {@link RateLimitStore}: the key prefixes keep
 * their counters apart.
 *
 * @param signIn {@code signin:<identifier>}: {@code IdentityService.signIn}, or {@code null} for
 *     the default
 * @param passwordReset {@code pwreset:<email>}: {@code IdentityService.requestPasswordReset}, or
 *     {@code null} for the default
 * @param emailVerification {@code verifyemail:<userId>}: {@code
 *     IdentityService.requestEmailVerification}, or {@code null} for the default
 * @param accountUnlock {@code unlock:<userId>}: {@code IdentityService.requestAccountUnlock}, or
 *     {@code null} for the default
 * @param signInLink {@code pwless:<email>}: {@code IdentityService.requestSignInLink}, or {@code
 *     null} for the default
 * @param signInCode {@code otp:signin:<email>}: requesting and verifying a sign-in code, or {@code
 *     null} for the default
 */
public record IdentityRateLimiters(
    @Nullable RateLimiter signIn,
    @Nullable RateLimiter passwordReset,
    @Nullable RateLimiter emailVerification,
    @Nullable RateLimiter accountUnlock,
    @Nullable RateLimiter signInLink,
    @Nullable RateLimiter signInCode) {
  /** No overrides. */
  public static final IdentityRateLimiters NONE =
      new IdentityRateLimiters(null, null, null, null, null, null);

  /**
   * Starts a set of overrides with none set.
   *
   * @return a builder
   */
  public static Builder builder() {
    return new Builder();
  }

  /** Builds {@link IdentityRateLimiters}. */
  public static final class Builder {
    private @Nullable RateLimiter signIn;
    private @Nullable RateLimiter passwordReset;
    private @Nullable RateLimiter emailVerification;
    private @Nullable RateLimiter accountUnlock;
    private @Nullable RateLimiter signInLink;
    private @Nullable RateLimiter signInCode;

    private Builder() {}

    /**
     * Sets the limiter for {@code signin:<identifier>}: {@code IdentityService.signIn}.
     *
     * @param limiter the limiter, or {@code null} for the default
     * @return this builder
     */
    public Builder signIn(@Nullable RateLimiter limiter) {
      this.signIn = limiter;
      return this;
    }

    /**
     * Sets the limiter for {@code pwreset:<email>}: {@code IdentityService.requestPasswordReset}.
     *
     * @param limiter the limiter, or {@code null} for the default
     * @return this builder
     */
    public Builder passwordReset(@Nullable RateLimiter limiter) {
      this.passwordReset = limiter;
      return this;
    }

    /**
     * Sets the limiter for {@code verifyemail:<userId>}: {@code
     * IdentityService.requestEmailVerification}.
     *
     * @param limiter the limiter, or {@code null} for the default
     * @return this builder
     */
    public Builder emailVerification(@Nullable RateLimiter limiter) {
      this.emailVerification = limiter;
      return this;
    }

    /**
     * Sets the limiter for {@code unlock:<userId>}: {@code IdentityService.requestAccountUnlock}.
     *
     * @param limiter the limiter, or {@code null} for the default
     * @return this builder
     */
    public Builder accountUnlock(@Nullable RateLimiter limiter) {
      this.accountUnlock = limiter;
      return this;
    }

    /**
     * Sets the limiter for {@code pwless:<email>}: {@code IdentityService.requestSignInLink}.
     *
     * @param limiter the limiter, or {@code null} for the default
     * @return this builder
     */
    public Builder signInLink(@Nullable RateLimiter limiter) {
      this.signInLink = limiter;
      return this;
    }

    /**
     * Sets the limiter for {@code otp:signin:<email>}: requesting and verifying a sign-in code.
     *
     * @param limiter the limiter, or {@code null} for the default
     * @return this builder
     */
    public Builder signInCode(@Nullable RateLimiter limiter) {
      this.signInCode = limiter;
      return this;
    }

    /**
     * Builds the overrides.
     *
     * @return the overrides
     */
    public IdentityRateLimiters build() {
      return new IdentityRateLimiters(
          signIn, passwordReset, emailVerification, accountUnlock, signInLink, signInCode);
    }
  }
}
