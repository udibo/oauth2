package com.udibo.oauth2.identity.external;

/**
 * Why an external sign-in failed. Switch on it to decide whether to alert an operator ({@link
 * #CONFIGURATION}) or ask the user to sign in again (everything else).
 */
public enum ExternalAuthErrorCode {
  /**
   * The connector is miswired (bad issuer, failed discovery, missing endpoint, provider and
   * transient mismatch). Fix the deployment; retrying will not help.
   */
  CONFIGURATION("configuration"),
  /** The provider refused the request or answered something unusable. */
  PROVIDER_ERROR("provider_error"),
  /**
   * The callback has no {@code code} or {@code state}, repeats a parameter, or its {@code iss} (RFC
   * 9207) is not the provider's issuer.
   */
  INVALID_CALLBACK("invalid_callback"),
  /** The callback {@code state} is not this attempt's. */
  STATE_MISMATCH("state_mismatch"),
  /** The attempt outlived the flow's maximum age. */
  TRANSIENT_EXPIRED("transient_expired"),
  /** The ID token {@code nonce} is not this attempt's. */
  NONCE_MISMATCH("nonce_mismatch");

  private final String value;

  ExternalAuthErrorCode(String value) {
    this.value = value;
  }

  /**
   * The wire name TypeScript uses.
   *
   * @return the name, such as {@code provider_error}
   */
  public String value() {
    return value;
  }
}
