package com.udibo.oauth2.bff;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The custom-header CSRF guard on credentialed requests: the session probe, a non-GET logout and
 * every proxied or protected call. A cross-site page cannot add a custom header without a CORS
 * preflight, so its presence shows the request came from the app.
 *
 * @param enabled whether the guard is on; {@code true} by default
 * @param headerName the header; {@code x-csrf} by default, compared case-insensitively
 * @param headerValue the value the header must carry, or {@code null} for any non-empty value
 */
public record CsrfOptions(boolean enabled, String headerName, @Nullable String headerValue) {
  /** On, with the {@code x-csrf} header and any non-empty value. */
  public static final CsrfOptions DEFAULTS = new CsrfOptions(true, "x-csrf", null);

  /** Off. Use it only when another guard covers cross-site requests. */
  public static final CsrfOptions DISABLED = new CsrfOptions(false, "x-csrf", null);

  /**
   * Checks the header name.
   *
   * @throws IllegalArgumentException when the header name is empty
   */
  public CsrfOptions {
    Objects.requireNonNull(headerName, "headerName");
    if (headerName.isEmpty()) {
      throw new IllegalArgumentException("the CSRF header name must not be empty");
    }
  }

  /**
   * These options with another header name.
   *
   * @param headerName the header
   * @return the new options
   */
  public CsrfOptions withHeaderName(String headerName) {
    return new CsrfOptions(enabled, headerName, headerValue);
  }

  /**
   * These options requiring an exact header value.
   *
   * @param headerValue the value, or {@code null} for any non-empty value
   * @return the new options
   */
  public CsrfOptions withHeaderValue(@Nullable String headerValue) {
    return new CsrfOptions(enabled, headerName, headerValue);
  }
}
