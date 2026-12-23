package com.udibo.oauth2.identity;

import java.util.Objects;

/**
 * Where {@link IdentityRoutes} answers, as the full request paths an adapter matches. Use {@link
 * #under(String)} to mount every route below a prefix.
 *
 * @param signUp the sign-up route; {@code /signup} by default
 * @param signIn the sign-in route; {@code /signin} by default
 * @param requestPasswordReset the password-reset request route (enumeration-safe); {@code
 *     /password/reset-request} by default
 * @param resetPassword the password-reset route, which spends the token; {@code /password/reset} by
 *     default
 * @param verifyEmail the email-verification route, which spends the token; {@code /email/verify} by
 *     default
 */
public record IdentityPaths(
    String signUp,
    String signIn,
    String requestPasswordReset,
    String resetPassword,
    String verifyEmail) {
  /** The default paths, unprefixed. */
  public static final IdentityPaths DEFAULTS =
      new IdentityPaths(
          "/signup", "/signin", "/password/reset-request", "/password/reset", "/email/verify");

  /** Checks that every path starts with {@code /}. */
  public IdentityPaths {
    check(signUp, "signUp");
    check(signIn, "signIn");
    check(requestPasswordReset, "requestPasswordReset");
    check(resetPassword, "resetPassword");
    check(verifyEmail, "verifyEmail");
  }

  private static void check(String path, String name) {
    Objects.requireNonNull(path, name);
    if (!path.startsWith("/")) {
      throw new IllegalArgumentException("the " + name + " path must start with '/'");
    }
  }

  /**
   * These paths below {@code prefix}, such as {@code /auth}.
   *
   * @param prefix the prefix, starting with {@code /} and not ending with one
   * @return the new paths
   * @throws IllegalArgumentException when the prefix is malformed
   */
  public IdentityPaths under(String prefix) {
    check(prefix, "prefix");
    if (prefix.endsWith("/")) {
      throw new IllegalArgumentException("the prefix must not end with '/'");
    }
    return new IdentityPaths(
        prefix + signUp,
        prefix + signIn,
        prefix + requestPasswordReset,
        prefix + resetPassword,
        prefix + verifyEmail);
  }

  /**
   * These paths with another sign-up path.
   *
   * @param value the path
   * @return the new paths
   */
  public IdentityPaths withSignUp(String value) {
    return new IdentityPaths(value, signIn, requestPasswordReset, resetPassword, verifyEmail);
  }

  /**
   * These paths with another sign-in path.
   *
   * @param value the path
   * @return the new paths
   */
  public IdentityPaths withSignIn(String value) {
    return new IdentityPaths(signUp, value, requestPasswordReset, resetPassword, verifyEmail);
  }

  /**
   * These paths with another password-reset request path.
   *
   * @param value the path
   * @return the new paths
   */
  public IdentityPaths withRequestPasswordReset(String value) {
    return new IdentityPaths(signUp, signIn, value, resetPassword, verifyEmail);
  }

  /**
   * These paths with another password-reset path.
   *
   * @param value the path
   * @return the new paths
   */
  public IdentityPaths withResetPassword(String value) {
    return new IdentityPaths(signUp, signIn, requestPasswordReset, value, verifyEmail);
  }

  /**
   * These paths with another email-verification path.
   *
   * @param value the path
   * @return the new paths
   */
  public IdentityPaths withVerifyEmail(String value) {
    return new IdentityPaths(signUp, signIn, requestPasswordReset, resetPassword, value);
  }
}
