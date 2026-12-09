package com.udibo.oauth2.identity;

import org.jspecify.annotations.Nullable;

/**
 * The app's delivery transports. A missing hook means that message is never sent; the flow still
 * mints and stores the token or code.
 *
 * <p>A hook that throws (a mailer outage, say) is trapped: the flow invalidates the just-minted
 * credential, best effort, and still answers uniformly, so a transport outage can't reveal which
 * accounts exist. Each trapped failure emits a {@code delivery.failed} identity event.
 *
 * @param sendEmailVerification sends an email-verification link, or {@code null}
 * @param sendPasswordReset sends a password-reset link, or {@code null}
 * @param sendAccountUnlock sends an account-unlock link after a lockout, or {@code null}
 * @param sendSignInLink sends a passwordless sign-in link, or {@code null}
 * @param sendSignInCode sends a one-time sign-in code, or {@code null}
 */
public record DeliveryHooks(
    @Nullable DeliveryHook sendEmailVerification,
    @Nullable DeliveryHook sendPasswordReset,
    @Nullable DeliveryHook sendAccountUnlock,
    @Nullable DeliveryHook sendSignInLink,
    @Nullable CodeDeliveryHook sendSignInCode) {
  /** No hooks: nothing is sent. */
  public static final DeliveryHooks NONE = new DeliveryHooks(null, null, null, null, null);

  /**
   * Starts a set of hooks with none set.
   *
   * @return a builder
   */
  public static Builder builder() {
    return new Builder();
  }

  /** Builds {@link DeliveryHooks}. */
  public static final class Builder {
    private @Nullable DeliveryHook sendEmailVerification;
    private @Nullable DeliveryHook sendPasswordReset;
    private @Nullable DeliveryHook sendAccountUnlock;
    private @Nullable DeliveryHook sendSignInLink;
    private @Nullable CodeDeliveryHook sendSignInCode;

    private Builder() {}

    /**
     * Sets the email-verification transport.
     *
     * @param hook the hook, or {@code null} for none
     * @return this builder
     */
    public Builder sendEmailVerification(@Nullable DeliveryHook hook) {
      this.sendEmailVerification = hook;
      return this;
    }

    /**
     * Sets the password-reset transport.
     *
     * @param hook the hook, or {@code null} for none
     * @return this builder
     */
    public Builder sendPasswordReset(@Nullable DeliveryHook hook) {
      this.sendPasswordReset = hook;
      return this;
    }

    /**
     * Sets the account-unlock transport.
     *
     * @param hook the hook, or {@code null} for none
     * @return this builder
     */
    public Builder sendAccountUnlock(@Nullable DeliveryHook hook) {
      this.sendAccountUnlock = hook;
      return this;
    }

    /**
     * Sets the sign-in link transport.
     *
     * @param hook the hook, or {@code null} for none
     * @return this builder
     */
    public Builder sendSignInLink(@Nullable DeliveryHook hook) {
      this.sendSignInLink = hook;
      return this;
    }

    /**
     * Sets the sign-in code transport.
     *
     * @param hook the hook, or {@code null} for none
     * @return this builder
     */
    public Builder sendSignInCode(@Nullable CodeDeliveryHook hook) {
      this.sendSignInCode = hook;
      return this;
    }

    /**
     * Builds the hooks.
     *
     * @return the hooks
     */
    public DeliveryHooks build() {
      return new DeliveryHooks(
          sendEmailVerification,
          sendPasswordReset,
          sendAccountUnlock,
          sendSignInLink,
          sendSignInCode);
    }
  }
}
