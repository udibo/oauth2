package com.udibo.oauth2.identity;

import java.util.Optional;

/**
 * The stable identity error codes and their HTTP statuses ({@code spec/identity.yaml}). The library
 * raises {@link #RATE_LIMITED}, {@link #WEAK_PASSWORD} and the MFA and passkey codes; the rest are
 * for the application's stores and routes to throw, such as {@link #IDENTIFIER_TAKEN} on a
 * duplicate sign-up.
 */
public enum IdentityErrorCode {
  /** The identifier and secret do not match an account (401). */
  INVALID_CREDENTIALS("invalid_credentials", 401),
  /** A presented link, token or code is not valid (400). */
  INVALID_TOKEN("invalid_token", 400),
  /** Too many attempts for this key; always carries a retry-after duration (429). */
  RATE_LIMITED("rate_limited", 429),
  /** The password policy refused the new password (422). */
  WEAK_PASSWORD("weak_password", 422),
  /** Another account already uses this login or email (409). */
  IDENTIFIER_TAKEN("identifier_taken", 409),
  /** The flow needs a verified email address and this account has none (403). */
  EMAIL_NOT_VERIFIED("email_not_verified", 403),
  /** The account has no active second factor (409). */
  MFA_NOT_ENROLLED("mfa_not_enrolled", 409),
  /** The account already has an active second factor (409). */
  MFA_ALREADY_ENROLLED("mfa_already_enrolled", 409),
  /** The account holds the most passkeys allowed (409). */
  PASSKEY_LIMIT_REACHED("passkey_limit_reached", 409),
  /** The presented passkey is not registered to an account (409). */
  PASSKEY_NOT_REGISTERED("passkey_not_registered", 409),
  /** The CAPTCHA verifier refused the request (403). */
  CAPTCHA_FAILED("captcha_failed", 403),
  /** The request came from an origin the service does not accept (403). */
  FORBIDDEN_ORIGIN("forbidden_origin", 403);

  private final String value;
  private final int status;

  IdentityErrorCode(String value, int status) {
    this.value = value;
    this.status = status;
  }

  /**
   * The wire form a front end switches on, such as {@code invalid_credentials}.
   *
   * @return the code's wire form
   */
  public String value() {
    return value;
  }

  /**
   * The HTTP status conventionally paired with the code.
   *
   * @return the status
   */
  public int status() {
    return status;
  }

  /**
   * Reads a wire form.
   *
   * @param value a wire form such as {@code rate_limited}
   * @return the code, or empty when it is not an identity error code
   */
  public static Optional<IdentityErrorCode> fromValue(String value) {
    for (IdentityErrorCode code : values()) {
      if (code.value.equals(value)) {
        return Optional.of(code);
      }
    }
    return Optional.empty();
  }

  @Override
  public String toString() {
    return value;
  }
}
