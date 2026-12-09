package com.udibo.oauth2.identity;

/** A second factor {@link MfaService} checks. */
public enum MfaMethod {
  /** A TOTP code from an authenticator app. */
  TOTP("totp"),
  /** A single-use recovery code. */
  RECOVERY("recovery");

  private final String value;

  MfaMethod(String value) {
    this.value = value;
  }

  /**
   * The wire form.
   *
   * @return {@code totp} or {@code recovery}
   */
  public String value() {
    return value;
  }
}
