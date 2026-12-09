package com.udibo.oauth2.identity;

/** Why a sign-in was refused. */
public enum SignInFailureReason {
  /** No account matched the identifier, and no resolver signed one in. */
  UNKNOWN_IDENTIFIER("unknown_identifier"),
  /** The account has no password, native or imported. */
  NO_PASSWORD("no_password"),
  /** The password did not match. */
  WRONG_PASSWORD("wrong_password"),
  /** A verifier or resolver could not check the password; not counted toward the lockout. */
  NOT_CHECKED("not_checked");

  private final String value;

  SignInFailureReason(String value) {
    this.value = value;
  }

  /**
   * The wire form.
   *
   * @return the name TypeScript uses, such as {@code unknown_identifier}
   */
  public String value() {
    return value;
  }
}
