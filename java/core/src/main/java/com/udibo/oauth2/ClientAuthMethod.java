package com.udibo.oauth2;

/**
 * How a {@link DirectClient} authenticates to the token, introspection and revocation endpoints.
 */
public enum ClientAuthMethod {
  /** A public client: sends {@code client_id} in the form and no secret. */
  NONE("none"),
  /** HTTP Basic with the form-url-encoded client id and secret (RFC 6749 section 2.3.1). */
  CLIENT_SECRET_BASIC("client_secret_basic"),
  /** {@code client_id} and {@code client_secret} in the form body. */
  CLIENT_SECRET_POST("client_secret_post");

  private final String value;

  ClientAuthMethod(String value) {
    this.value = value;
  }

  /**
   * The registered name, such as {@code client_secret_basic}.
   *
   * @return the wire value
   */
  public String value() {
    return value;
  }
}
