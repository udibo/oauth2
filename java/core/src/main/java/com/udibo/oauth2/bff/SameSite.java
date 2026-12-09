package com.udibo.oauth2.bff;

/** A cookie's {@code SameSite} policy. */
public enum SameSite {
  /** Sent only on same-site requests. */
  STRICT("Strict"),
  /** Also sent on top-level navigations from other sites. */
  LAX("Lax"),
  /** Sent on every request; requires {@code Secure}. */
  NONE("None");

  private final String value;

  SameSite(String value) {
    this.value = value;
  }

  /**
   * The attribute value as a {@code Set-Cookie} header spells it.
   *
   * @return {@code Strict}, {@code Lax} or {@code None}
   */
  public String value() {
    return value;
  }
}
