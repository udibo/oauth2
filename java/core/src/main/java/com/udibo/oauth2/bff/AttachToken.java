package com.udibo.oauth2.bff;

import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import java.util.List;
import java.util.Objects;

/** What {@link Bff#attachToken} decided for an API request. */
public sealed interface AttachToken {
  /**
   * Forward the request: it carries the session's access token when the browser has a session, and
   * the response must carry {@code setCookies}.
   *
   * @param request the request to forward
   * @param setCookies the {@code Set-Cookie} values to add to the response
   */
  record Continue(HttpRequest request, List<String> setCookies) implements AttachToken {
    /** Copies the cookie list. */
    public Continue {
      Objects.requireNonNull(request, "request");
      setCookies = List.copyOf(setCookies);
    }
  }

  /**
   * Answer with this response instead of forwarding: the CSRF guard refused the request, or the
   * session could not be refreshed.
   *
   * @param response the response, with its cookies
   */
  record Respond(HttpResponse response) implements AttachToken {
    /** Checks the response is present. */
    public Respond {
      Objects.requireNonNull(response, "response");
    }
  }
}
