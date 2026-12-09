package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpHeaders;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What an {@link EndSessionHandler} asks the authorization server to do after it ends the session.
 *
 * @param refused whether the application refused this logout, for example because the verified
 *     {@code id_token_hint} names a different person than the current session. The caller's
 *     redirect and every header are then ignored, so the response neither sends the browser to the
 *     relying party nor clears the session; it answers at {@code fallback} if given, otherwise 204
 * @param headers headers to add to the response, typically the session-clearing {@code Set-Cookie};
 *     the server owns {@code Location} and {@code Cache-Control}. Ignored when refused
 * @param fallback where to send the browser when the request named no authorized {@code
 *     post_logout_redirect_uri}, such as the application's "signed out" page, or {@code null} for a
 *     204. Not validated: it comes from application code, not from the request
 */
public record EndSessionResult(boolean refused, HttpHeaders headers, @Nullable String fallback) {
  /** The normal logout with no headers and no fallback. */
  public static final EndSessionResult NONE = new EndSessionResult(false, HttpHeaders.EMPTY, null);

  /** Checks the headers. */
  public EndSessionResult {
    Objects.requireNonNull(headers, "headers");
  }

  /**
   * The normal logout, adding {@code headers} and falling back to {@code fallback}.
   *
   * @param headers the headers to add
   * @param fallback the fallback location, or {@code null}
   * @return the result
   */
  public static EndSessionResult of(HttpHeaders headers, @Nullable String fallback) {
    return new EndSessionResult(false, headers, fallback);
  }

  /**
   * A refused logout, answered at {@code fallback} or with a 204.
   *
   * @param fallback the fallback location, or {@code null}
   * @return the result
   */
  public static EndSessionResult refused(@Nullable String fallback) {
    return new EndSessionResult(true, HttpHeaders.EMPTY, fallback);
  }
}
