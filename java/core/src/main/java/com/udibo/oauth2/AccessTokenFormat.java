package com.udibo.oauth2;

/** Whether a client's access tokens are signed JWTs or random opaque values. */
public enum AccessTokenFormat {
  /** A signed {@code at+jwt} (RFC 9068) that resource servers verify with the issuer's keys. */
  JWT("jwt"),
  /** A random value that resource servers resolve through introspection (RFC 7662). */
  OPAQUE("opaque");

  private final String value;

  AccessTokenFormat(String value) {
    this.value = value;
  }

  /**
   * The format's name, {@code jwt} or {@code opaque}.
   *
   * @return the name
   */
  public String value() {
    return value;
  }
}
