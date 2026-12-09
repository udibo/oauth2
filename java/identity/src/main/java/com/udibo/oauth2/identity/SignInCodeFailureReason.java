package com.udibo.oauth2.identity;

/** Why a sign-in code was refused, as only the event reports it. */
public enum SignInCodeFailureReason {
  /** A wrong code. */
  INVALID("invalid"),
  /** The code expired. */
  EXPIRED("expired"),
  /** The code ran out of attempts. */
  LOCKED("locked"),
  /** No account, or no stored address, for the email. */
  UNKNOWN_EMAIL("unknown_email");

  private final String value;

  SignInCodeFailureReason(String value) {
    this.value = value;
  }

  /**
   * The wire form.
   *
   * @return the name TypeScript uses, such as {@code invalid}
   */
  public String value() {
    return value;
  }
}
