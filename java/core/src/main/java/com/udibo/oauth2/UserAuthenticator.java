package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpRequest;

/**
 * Authenticates the user during an authorization request. Before issuing a code the server checks a
 * {@link UserAuthentication.SignedIn} against the request with {@link
 * AuthenticationRequest#shortfall} and answers {@code login_required} when it fails, so return a
 * {@link UserAuthentication.Reply} sending the user to sign in again whenever the session cannot
 * meet the request.
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
@FunctionalInterface
public interface UserAuthenticator<C extends Client, U extends User> {
  /**
   * Authenticates the user.
   *
   * @param request the authorization request, in its GET form
   * @param authentication what the server validated about the request
   * @return the outcome
   * @throws Exception an {@link OAuth2Exception} to refuse, anything else on failure
   */
  UserAuthentication<U> authenticate(
      HttpRequest request, AuthorizeAuthenticationRequest<C> authentication) throws Exception;
}
