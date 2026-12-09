package com.udibo.oauth2.identity;

import java.util.Objects;

/** What {@link PasskeyService#finishRegistration} answers. */
public sealed interface PasskeyRegistration {
  /**
   * The passkey was stored.
   *
   * @param passkey the stored passkey
   * @param userVerified whether the person was verified (PIN or biometric) while creating it
   */
  record Registered(Passkey passkey, boolean userVerified) implements PasskeyRegistration {
    /**
     * Checks the fields.
     *
     * @param passkey the stored passkey
     * @param userVerified whether the person was verified
     */
    public Registered {
      Objects.requireNonNull(passkey, "passkey");
    }
  }

  /**
   * The registration was refused.
   *
   * @param reason why
   */
  record Failed(PasskeyRegistrationFailureReason reason) implements PasskeyRegistration {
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
