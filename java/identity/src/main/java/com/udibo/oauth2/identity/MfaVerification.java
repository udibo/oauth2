package com.udibo.oauth2.identity;

import java.util.Objects;

/** What {@link MfaService#verify} answers. */
public sealed interface MfaVerification {
  /**
   * Whether the code was accepted.
   *
   * @return {@code true} for an accepted code
   */
  boolean valid();

  /**
   * The code was refused.
   *
   * @param reason why
   */
  record Refused(MfaVerifyFailureReason reason) implements MfaVerification {
    /**
     * Checks the field.
     *
     * @param reason why
     */
    public Refused {
      Objects.requireNonNull(reason, "reason");
    }

    @Override
    public boolean valid() {
      return false;
    }
  }

  /** A TOTP code was accepted and its step spent. */
  record TotpAccepted() implements MfaVerification {
    @Override
    public boolean valid() {
      return true;
    }
  }

  /**
   * A recovery code was accepted and burned.
   *
   * @param remainingRecoveryCodes unused codes left, counted from the set read before the burn; a
   *     code burned concurrently is not yet subtracted
   */
  record RecoveryAccepted(int remainingRecoveryCodes) implements MfaVerification {
    @Override
    public boolean valid() {
      return true;
    }
  }
}
