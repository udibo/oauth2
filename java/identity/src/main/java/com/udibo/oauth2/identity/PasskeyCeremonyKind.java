package com.udibo.oauth2.identity;

/** Which ceremony issued a challenge; a challenge never crosses ceremonies. */
public enum PasskeyCeremonyKind {
  /** A registration ceremony. */
  REGISTRATION("registration"),
  /** A sign-in ceremony. */
  AUTHENTICATION("authentication");

  private final String value;

  PasskeyCeremonyKind(String value) {
    this.value = value;
  }

  /**
   * The wire name.
   *
   * @return {@code registration} or {@code authentication}
   */
  public String value() {
    return value;
  }
}
