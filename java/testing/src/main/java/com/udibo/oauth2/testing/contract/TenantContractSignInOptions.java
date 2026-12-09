package com.udibo.oauth2.testing.contract;

/**
 * How {@link TenantContractFixture#signIn} signs a person in.
 *
 * @param sameBrowser sign in from the browser this person's previous sign-in used, so the tenant
 *     continues that login session instead of starting another. The suite asks for it only straight
 *     after that previous sign-in
 */
public record TenantContractSignInOptions(boolean sameBrowser) {
  /** A sign-in from a new browser. */
  public static final TenantContractSignInOptions NEW_BROWSER =
      new TenantContractSignInOptions(false);

  /** A sign-in from the browser of the person's previous sign-in. */
  public static final TenantContractSignInOptions SAME_BROWSER =
      new TenantContractSignInOptions(true);
}
