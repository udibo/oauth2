package com.udibo.oauth2.bff;

import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;

/**
 * Answers a failed sign-in callback, for example with an error page. Without one the BFF answers
 * {@code 400} with the error's JSON.
 */
@FunctionalInterface
public interface OnCallbackError {
  /**
   * Answers the failure. The BFF adds {@code Cache-Control: no-store} and its cookies.
   *
   * @param request the callback request
   * @param error why it failed
   * @return the response
   * @throws Exception when no response can be built; the BFF answers with a server error
   */
  HttpResponse onCallbackError(HttpRequest request, BffCallbackError error) throws Exception;
}
