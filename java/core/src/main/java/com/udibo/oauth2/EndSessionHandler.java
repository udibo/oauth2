package com.udibo.oauth2;

import org.jspecify.annotations.Nullable;

/**
 * Ends the application's session for an OpenID Connect RP-Initiated Logout. Called for every logout
 * request that reaches the endpoint, including ones whose parameters do not check out: refusing to
 * end a session because a redirect was unauthorized would leave the person signed in. The one
 * request that never reaches it is a self-contradictory one, a {@code client_id} that is not an
 * audience of the {@code id_token_hint} it came with.
 *
 * @param <TClient> the application's client type
 */
@FunctionalInterface
public interface EndSessionHandler<TClient extends Client> {
  /**
   * Ends the session the request carries.
   *
   * @param context the logout request and what the server verified about it
   * @return what to do afterwards, or {@code null} for {@link EndSessionResult#NONE}
   * @throws Exception any failure, answered as {@code server_error}
   */
  @Nullable EndSessionResult endSession(EndSessionContext<TClient> context) throws Exception;
}
