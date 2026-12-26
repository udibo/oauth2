package com.udibo.oauth2;

import java.io.Serial;

/**
 * An ID token that {@link DirectClient#verifyIdToken} refused, or a sign-in whose ID token does not
 * show the authentication a {@code max_age} asked for. Its code is {@code server_error}: the issuer
 * sent something this client cannot accept.
 */
public final class InvalidIdTokenException extends UpstreamOAuth2Exception {
  @Serial private static final long serialVersionUID = 1L;

  /** Why the token was refused. */
  public enum Reason {
    /** Malformed, unsigned by the issuer, addressed elsewhere, expired, or otherwise invalid. */
    INVALID,
    /** The {@code nonce} is missing or does not match the one sent. */
    NONCE,
    /** {@code auth_time} is missing or older than the requested {@code max_age} allows. */
    AUTHENTICATION_AGE
  }

  /** Why the token was refused. */
  private final Reason reason;

  /**
   * Creates the exception.
   *
   * @param reason why the token was refused
   */
  public InvalidIdTokenException(Reason reason) {
    super(ErrorCode.Standard.SERVER_ERROR, describe(reason), null, null);
    this.reason = reason;
  }

  InvalidIdTokenException(String diagnostic) {
    super(ErrorCode.Standard.SERVER_ERROR, diagnostic, null, null);
    this.reason = Reason.INVALID;
  }

  private static String describe(Reason reason) {
    return switch (reason) {
      case INVALID -> "invalid ID token";
      case NONCE -> "invalid ID token: nonce mismatch";
      case AUTHENTICATION_AGE -> "invalid ID token: authentication age requirement failed";
    };
  }

  /**
   * Why the token was refused.
   *
   * @return the reason
   */
  public Reason reason() {
    return reason;
  }
}
