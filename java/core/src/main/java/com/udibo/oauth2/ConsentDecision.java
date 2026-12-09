package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpResponse;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/** What a {@link ConsentHandler} answers. */
public sealed interface ConsentDecision {
  /**
   * Consent granted.
   *
   * @param scope a scope that replaces the one to grant (RFC 6749 §3.3 allows partial grants), or
   *     {@code null} to keep it; the server does not check it against the request, so return a
   *     subset
   */
  record Approved(@Nullable Scope scope) implements ConsentDecision {}

  /** Consent refused: the server redirects with {@code access_denied}. */
  record Declined() implements ConsentDecision {}

  /**
   * A response sent to the browser as it is, such as a consent page that resubmits to the
   * authorization endpoint. Under {@code prompt=none} the server answers {@code consent_required}
   * instead.
   *
   * @param response the response
   */
  record Reply(HttpResponse response) implements ConsentDecision {
    /** Checks the response. */
    public Reply {
      Objects.requireNonNull(response, "response");
    }
  }
}
