package com.udibo.oauth2;

import org.jspecify.annotations.Nullable;

/**
 * Asks the user to consent during an authorization request. The server calls it when the scope to
 * grant is not covered by the user's authorized scope, and always under {@code prompt=consent}.
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
@FunctionalInterface
public interface ConsentHandler<C extends Client, U extends User> {
  /**
   * Decides consent.
   *
   * @param client the client
   * @param scope the scope to grant, or {@code null}
   * @param user the user
   * @param authentication the request's authentication controls, with its resource and the actor
   *     when there is one
   * @return the decision
   * @throws Exception an {@link OAuth2Exception} to refuse, anything else on failure
   */
  ConsentDecision handle(
      C client, @Nullable Scope scope, U user, AuthenticationRequest authentication)
      throws Exception;
}
