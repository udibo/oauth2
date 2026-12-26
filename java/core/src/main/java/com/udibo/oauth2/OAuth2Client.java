package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import java.util.Map;
import java.util.function.Consumer;
import org.jspecify.annotations.Nullable;

/**
 * The application-facing surface of a signed-in user's session, shared by the direct client ({@link
 * ClientSession#applicationClient}) and the BFF client. Sign-in and sign-out return the URL to send
 * the browser to.
 */
public interface OAuth2Client {
  /**
   * Begins a sign-in.
   *
   * @param returnTo where the application continues after the callback, or {@code null}
   * @return the URL to send the browser to
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the request cannot be made or stored
   */
  String login(@Nullable String returnTo) throws Exception;

  /**
   * Signs out locally, then returns the issuer's end-session URL when there is one to visit.
   *
   * @param returnTo where the issuer sends the browser after signing out, on the application's own
   *     origin, or {@code null}
   * @return the URL to send the browser to, or {@code null} when signing out finished locally
   * @throws IllegalArgumentException when {@code returnTo} is outside the application's origin
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the store or revocation fails
   */
  @Nullable String logout(@Nullable String returnTo) throws Exception;

  /**
   * The current session.
   *
   * @return the state; {@link SessionState#SIGNED_OUT} when there is no session
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the store, ID token verification or UserInfo fails
   */
  SessionState getSession() throws Exception;

  /**
   * Refreshes the access token when there is a refresh token, then reports the session.
   *
   * @return the state
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the refresh or the session read fails
   */
  SessionState renewSession() throws Exception;

  /**
   * The signed-in user's claims, as {@link #getSession} reports them.
   *
   * @return the claims, or {@code null} when signed out or unknown
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception as {@link #getSession} throws
   */
  @Nullable Map<String, @Nullable Object> getUser() throws Exception;

  /**
   * Sends a request to the trusted resource origin with the session's credentials.
   *
   * @param request the request
   * @return the response
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when there is no usable session or the request fails
   */
  HttpResponse send(HttpRequest request) throws Exception;

  /**
   * Adds a listener for the session's events.
   *
   * @param listener receives events in commit order
   * @return stops delivery to this listener
   */
  Subscription subscribe(Consumer<ClientEvent> listener);
}
