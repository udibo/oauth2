package com.udibo.oauth2.identity;

/** Why {@link MfaService#verify} refused a code. */
public enum MfaVerifyFailureReason {
  /** A wrong code, a non-recovery string, or a user with no active credential. */
  INVALID("invalid"),
  /**
   * A valid TOTP code whose time step was already spent: the classic sign of an intercepted or
   * reused code.
   */
  REPLAYED("replayed");

  private final String value;

  MfaVerifyFailureReason(String value) {
    this.value = value;
  }

  /**
   * The wire form.
   *
   * @return {@code invalid} or {@code replayed}
   */
  public String value() {
    return value;
  }
}
