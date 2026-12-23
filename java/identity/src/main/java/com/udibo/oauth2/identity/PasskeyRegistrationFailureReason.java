package com.udibo.oauth2.identity;

/** Why {@link PasskeyService#finishRegistration} refused a registration. */
public enum PasskeyRegistrationFailureReason {
  /** The ceremony id is unknown, spent or expired. */
  EXPIRED_CHALLENGE("expired_challenge"),
  /** The response failed verification, or belongs to another user, relying party or ceremony. */
  INVALID("invalid"),
  /** This credential is already registered. */
  DUPLICATE("duplicate"),
  /** The user already holds the most passkeys allowed. */
  LIMIT_REACHED("limit_reached");

  private final String value;

  PasskeyRegistrationFailureReason(String value) {
    this.value = value;
  }

  /**
   * The wire name.
   *
   * @return the name, such as {@code expired_challenge}
   */
  public String value() {
    return value;
  }
}
