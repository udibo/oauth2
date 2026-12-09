package com.udibo.oauth2;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * Trusted application configuration for {@link ReturnTo#loginContinuation}.
 *
 * @param authorizeEndpoint the authorization endpoint, an absolute URL or a path. When {@code
 *     returnTo} points at it, the in-flight authorization request is resumed. {@code null}, an
 *     empty value or one the WHATWG URL parser refuses starts a fresh login for every {@code
 *     returnTo}.
 * @param loginPath the login path for a fresh login; {@code /auth/login} by default
 * @param defaultReturnTo the fallback for a missing or unsafe {@code returnTo}; {@code /} by
 *     default
 * @param maxReturnToLength the longest {@code returnTo} accepted, in UTF-16 code units; {@link
 *     ReturnTo#DEFAULT_MAX_LENGTH} by default
 */
public record LoginContinuationOptions(
    @Nullable String authorizeEndpoint,
    String loginPath,
    String defaultReturnTo,
    int maxReturnToLength) {

  /** No authorization endpoint, {@code /auth/login}, {@code /} and 2048. */
  public static final LoginContinuationOptions DEFAULTS =
      new LoginContinuationOptions(null, "/auth/login", "/", ReturnTo.DEFAULT_MAX_LENGTH);

  /**
   * Checks the options.
   *
   * @throws IllegalArgumentException when {@code maxReturnToLength} is negative
   */
  public LoginContinuationOptions {
    Objects.requireNonNull(loginPath, "loginPath");
    Objects.requireNonNull(defaultReturnTo, "defaultReturnTo");
    if (maxReturnToLength < 0) {
      throw new IllegalArgumentException("maxReturnToLength must not be negative");
    }
  }

  /**
   * These options with another authorization endpoint.
   *
   * @param authorizeEndpoint the authorization endpoint, or {@code null}
   * @return the new options
   */
  public LoginContinuationOptions withAuthorizeEndpoint(@Nullable String authorizeEndpoint) {
    return new LoginContinuationOptions(
        authorizeEndpoint, loginPath, defaultReturnTo, maxReturnToLength);
  }

  /**
   * These options with another login path.
   *
   * @param loginPath the login path
   * @return the new options
   */
  public LoginContinuationOptions withLoginPath(String loginPath) {
    return new LoginContinuationOptions(
        authorizeEndpoint, loginPath, defaultReturnTo, maxReturnToLength);
  }

  /**
   * These options with another fallback.
   *
   * @param defaultReturnTo the fallback
   * @return the new options
   */
  public LoginContinuationOptions withDefaultReturnTo(String defaultReturnTo) {
    return new LoginContinuationOptions(
        authorizeEndpoint, loginPath, defaultReturnTo, maxReturnToLength);
  }

  /**
   * These options with another length limit.
   *
   * @param maxReturnToLength the longest {@code returnTo}, in UTF-16 code units
   * @return the new options
   */
  public LoginContinuationOptions withMaxReturnToLength(int maxReturnToLength) {
    return new LoginContinuationOptions(
        authorizeEndpoint, loginPath, defaultReturnTo, maxReturnToLength);
  }
}
