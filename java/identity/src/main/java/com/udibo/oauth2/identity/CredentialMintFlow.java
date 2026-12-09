package com.udibo.oauth2.identity;

/** The request flow whose credential could not be minted. */
public enum CredentialMintFlow {
  /** A password-reset request. */
  PASSWORD_RESET("password_reset"),
  /** A sign-in link request. */
  SIGNIN_LINK("signin_link"),
  /** A sign-in code request. */
  SIGNIN_CODE("signin_code");

  private final String value;

  CredentialMintFlow(String value) {
    this.value = value;
  }

  /**
   * The wire form.
   *
   * @return the name TypeScript uses, such as {@code password_reset}
   */
  public String value() {
    return value;
  }
}
