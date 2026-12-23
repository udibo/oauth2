package com.udibo.oauth2.identity;

/**
 * The purposes the identity flows mint single-use tokens for. A purpose is a free string; these are
 * the ones {@code IdentityService} uses.
 */
public final class TokenPurpose {
  /** Email verification links. */
  public static final String EMAIL_VERIFICATION = "email-verification";

  /** Password reset links. */
  public static final String PASSWORD_RESET = "password-reset";

  /** Account unlock links. */
  public static final String ACCOUNT_UNLOCK = "account-unlock";

  /** Passwordless sign-in links. */
  public static final String SIGN_IN = "signin";

  private TokenPurpose() {}
}
