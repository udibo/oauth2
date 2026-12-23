package com.udibo.oauth2.bff;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The session cookie's attributes. The pending sign-in cookie shares the path, domain and {@code
 * Secure} setting, and is always {@code SameSite=Lax}.
 *
 * @param cookie the name and attributes; the name defaults to {@code __Host-oauth2_session} when
 *     the attributes allow that prefix, else {@code oauth2_session}, and {@code SameSite} to {@code
 *     Lax}
 * @param httpOnly whether scripts are kept away from the cookie; {@code null} means {@code true}
 * @param maxAge the cookie's lifetime; {@code null} means the session's lifetime in {@link
 *     SessionMode#OWN} and a browser-session cookie in {@link SessionMode#SHARED}
 */
public record BffCookieOptions(
    CookieOptions cookie, @Nullable Boolean httpOnly, @Nullable CookieMaxAge maxAge) {
  /** Every attribute at its default. */
  public static final BffCookieOptions DEFAULTS =
      new BffCookieOptions(CookieOptions.DEFAULTS, null, null);

  /** Checks that the cookie options are present. */
  public BffCookieOptions {
    Objects.requireNonNull(cookie, "cookie");
  }

  /**
   * These options with other cookie attributes.
   *
   * @param cookie the name and attributes
   * @return the new options
   */
  public BffCookieOptions withCookie(CookieOptions cookie) {
    return new BffCookieOptions(cookie, httpOnly, maxAge);
  }

  /**
   * These options with another {@code HttpOnly} setting.
   *
   * @param httpOnly whether scripts are kept away, or {@code null} for the default
   * @return the new options
   */
  public BffCookieOptions withHttpOnly(@Nullable Boolean httpOnly) {
    return new BffCookieOptions(cookie, httpOnly, maxAge);
  }

  /**
   * These options with another lifetime.
   *
   * @param maxAge the lifetime, or {@code null} for the default
   * @return the new options
   */
  public BffCookieOptions withMaxAge(@Nullable CookieMaxAge maxAge) {
    return new BffCookieOptions(cookie, httpOnly, maxAge);
  }
}
