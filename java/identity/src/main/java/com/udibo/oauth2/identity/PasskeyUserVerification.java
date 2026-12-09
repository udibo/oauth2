package com.udibo.oauth2.identity;

/**
 * Whether a ceremony must verify the user (a PIN, biometric or device unlock), not just their
 * presence.
 */
public enum PasskeyUserVerification {
  /**
   * Ask for user verification, accept a passkey without it and report whether it happened, so
   * security keys without a PIN still work.
   */
  PREFERRED("preferred"),
  /**
   * Ask for user verification and refuse a registration or sign-in whose authenticator did not
   * verify the user. Use it when a passkey is the only sign-in factor. Turning it on locks out
   * stored passkeys whose authenticator cannot verify the user.
   */
  REQUIRED("required");

  private final String value;

  PasskeyUserVerification(String value) {
    this.value = value;
  }

  /**
   * The wire name sent to the browser.
   *
   * @return {@code preferred} or {@code required}
   */
  public String value() {
    return value;
  }
}
