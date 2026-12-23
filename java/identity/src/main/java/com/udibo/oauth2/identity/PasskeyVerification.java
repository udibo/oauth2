package com.udibo.oauth2.identity;

import java.util.Objects;

/** What {@link PasskeyService#finishAuthentication} answers. */
public sealed interface PasskeyVerification {
  /**
   * The passkey signed in; its use is recorded.
   *
   * @param userId the account the passkey belongs to
   * @param passkey the passkey, with this use recorded
   * @param userVerified whether the authenticator verified the person. A user-verified passkey is a
   *     multi-factor authenticator on its own; without it, the passkey proves possession only
   */
  record Verified(String userId, Passkey passkey, boolean userVerified)
      implements PasskeyVerification {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param passkey the passkey
     * @param userVerified whether the person was verified
     */
    public Verified {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(passkey, "passkey");
    }
  }

  /**
   * The sign-in was refused. Tell the person only that the passkey did not work.
   *
   * @param reason why
   */
  record Failed(PasskeyVerifyFailureReason reason) implements PasskeyVerification {
    /**
     * Checks the field.
     *
     * @param reason why
     */
    public Failed {
      Objects.requireNonNull(reason, "reason");
    }
  }
}
