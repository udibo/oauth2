package com.udibo.oauth2.identity;

/** A {@link DeliveryHooks} transport, by its TypeScript name. */
public enum DeliveryHookName {
  /** {@link DeliveryHooks#sendEmailVerification()}. */
  SEND_EMAIL_VERIFICATION("sendEmailVerification"),
  /** {@link DeliveryHooks#sendPasswordReset()}. */
  SEND_PASSWORD_RESET("sendPasswordReset"),
  /** {@link DeliveryHooks#sendAccountUnlock()}. */
  SEND_ACCOUNT_UNLOCK("sendAccountUnlock"),
  /** {@link DeliveryHooks#sendSignInLink()}. */
  SEND_SIGN_IN_LINK("sendSignInLink"),
  /** {@link DeliveryHooks#sendSignInCode()}. */
  SEND_SIGN_IN_CODE("sendSignInCode");

  private final String value;

  DeliveryHookName(String value) {
    this.value = value;
  }

  /**
   * The wire form.
   *
   * @return the name TypeScript uses, such as {@code sendEmailVerification}
   */
  public String value() {
    return value;
  }
}
