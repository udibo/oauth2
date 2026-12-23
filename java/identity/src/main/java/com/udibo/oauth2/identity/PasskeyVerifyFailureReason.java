package com.udibo.oauth2.identity;

/**
 * Why {@link PasskeyService#finishAuthentication} refused a sign-in. Internal detail: tell the
 * person only that the passkey did not work.
 */
public enum PasskeyVerifyFailureReason {
  /** The ceremony id is unknown, spent or expired. */
  EXPIRED_CHALLENGE("expired_challenge"),
  /** No stored passkey has this credential id under this relying party. */
  UNKNOWN_PASSKEY("unknown_passkey"),
  /**
   * The signature, origin, RP ID, challenge, user-presence flag or user handle did not verify, or
   * the passkey is not the bound user's.
   */
  INVALID("invalid"),
  /** The authenticator's counter went backwards: a possible cloned authenticator. */
  SIGN_COUNT("sign_count"),
  /** A concurrent sign-in already advanced this passkey. */
  REPLAYED("replayed");

  private final String value;

  PasskeyVerifyFailureReason(String value) {
    this.value = value;
  }

  /**
   * The wire name.
   *
   * @return the name, such as {@code unknown_passkey}
   */
  public String value() {
    return value;
  }
}
