package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpResponse;
import java.util.Objects;

/**
 * The result of {@link DirectClient#sendResourceWithRefresh}: the resource's response and the token
 * to keep, which is a new one when the client refreshed. Persist {@link #token()} even when the
 * response is an error.
 *
 * @param response the resource's response
 * @param token the token the session should hold now
 */
public record ResourceResponse(HttpResponse response, ClientToken token) {
  /** Checks the fields. */
  public ResourceResponse {
    Objects.requireNonNull(response, "response");
    Objects.requireNonNull(token, "token");
  }
}
