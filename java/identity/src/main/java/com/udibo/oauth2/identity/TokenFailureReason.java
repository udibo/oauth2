package com.udibo.oauth2.identity;

/** Why an emailed link was refused. */
public enum TokenFailureReason {
  /** The link expired. */
  EXPIRED("expired"),
  /** The link is unknown, spent, or no longer addressed to the account. */
  INVALID("invalid"),
  /**
   * A live sign-in link opened in a browser other than the one that asked for it; only sign-in
   * links report it.
   */
  OTHER_BROWSER("other_browser");

  private final String value;

  TokenFailureReason(String value) {
    this.value = value;
  }

  /**
   * The wire form.
   *
   * @return the name TypeScript uses, such as {@code expired}
   */
  public String value() {
    return value;
  }
}
