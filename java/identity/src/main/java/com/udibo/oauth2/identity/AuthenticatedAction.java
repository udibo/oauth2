package com.udibo.oauth2.identity;

/** Which {@link IdentityRoutes} route authenticated the user it hands the application. */
public enum AuthenticatedAction {
  /** The sign-up route created the user. */
  SIGN_UP("signUp"),
  /** The sign-in route checked the user's password. */
  SIGN_IN("signIn");

  private final String value;

  AuthenticatedAction(String value) {
    this.value = value;
  }

  /**
   * The action's name as TypeScript spells it.
   *
   * @return {@code signUp} or {@code signIn}
   */
  public String value() {
    return value;
  }
}
