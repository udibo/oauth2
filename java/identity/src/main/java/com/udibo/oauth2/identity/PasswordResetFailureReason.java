package com.udibo.oauth2.identity;

/** Why a password reset failed. */
public enum PasswordResetFailureReason {
  /** The reset link was invalid, expired or spent; nothing changed. */
  INVALID_TOKEN("invalid_token"),
  /** The link was spent but the new password was not stored; the user needs a new link. */
  CREDENTIAL_WRITE_FAILED("credential_write_failed"),
  /** The password changed but the sessions service failed; revoke the sessions again. */
  SESSION_REVOCATION_FAILED("session_revocation_failed"),
  /** The password changed but the lockout could not be cleared; clear it again. */
  LOCKOUT_RESET_FAILED("lockout_reset_failed");

  private final String value;

  PasswordResetFailureReason(String value) {
    this.value = value;
  }

  /**
   * The wire form.
   *
   * @return the name TypeScript uses, such as {@code invalid_token}
   */
  public String value() {
    return value;
  }
}
