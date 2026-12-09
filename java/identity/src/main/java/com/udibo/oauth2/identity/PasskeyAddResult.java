package com.udibo.oauth2.identity;

/** What {@link PasskeyStore#addPasskey} did. */
public enum PasskeyAddResult {
  /** Inserted. */
  ADDED("added"),
  /** The credential id already exists. */
  DUPLICATE("duplicate"),
  /** The user already holds the limit of passkeys. */
  LIMIT_REACHED("limit_reached");

  private final String value;

  PasskeyAddResult(String value) {
    this.value = value;
  }

  /**
   * The wire name.
   *
   * @return {@code added}, {@code duplicate} or {@code limit_reached}
   */
  public String value() {
    return value;
  }
}
