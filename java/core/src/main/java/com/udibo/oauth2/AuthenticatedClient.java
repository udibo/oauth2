package com.udibo.oauth2;

import java.util.Objects;

/**
 * A client and the authentication check actually run for it. Grants read {@code method} instead of
 * parsing the request again: the code grant's replay revocation and the refresh grant's DPoP
 * binding depend on it.
 *
 * @param client the authenticated client
 * @param method the check that authenticated it
 * @param <C> the application's client type
 */
public record AuthenticatedClient<C extends Client>(C client, ClientAuthenticationMethod method) {
  /** Checks the fields. */
  public AuthenticatedClient {
    Objects.requireNonNull(client, "client");
    Objects.requireNonNull(method, "method");
  }
}
