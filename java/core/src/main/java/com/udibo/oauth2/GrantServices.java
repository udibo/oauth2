package com.udibo.oauth2;

/**
 * The core services every grant needs: client lookup and authentication, token storage, the policy
 * that decides scope and expiry, and the generator that mints token strings. A grant that needs
 * more defines its own services interface extending this one, and the server's services implement
 * every grant's.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface GrantServices<TClient extends Client, TUser extends User> {
  /**
   * Looks up and authenticates clients presenting a token request.
   *
   * @return the client service
   */
  ClientService<TClient, TUser> clientService();

  /**
   * Persists access and refresh tokens.
   *
   * @return the token store
   */
  TokenStore<TClient, TUser> tokenService();

  /**
   * Decides the scope and expiries of issued tokens.
   *
   * @return the token policy
   */
  TokenPolicy<TClient, TUser> tokenPolicy();

  /**
   * Mints access and refresh token strings.
   *
   * @return the token generator
   */
  TokenGenerator<TClient, TUser> tokenGenerator();

  /**
   * Services from four parts.
   *
   * @param clientService the client service
   * @param tokenService the token store
   * @param tokenPolicy the token policy
   * @param tokenGenerator the token generator
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the services
   */
  static <TClient extends Client, TUser extends User> GrantServices<TClient, TUser> of(
      ClientService<TClient, TUser> clientService,
      TokenStore<TClient, TUser> tokenService,
      TokenPolicy<TClient, TUser> tokenPolicy,
      TokenGenerator<TClient, TUser> tokenGenerator) {
    return new Simple<>(clientService, tokenService, tokenPolicy, tokenGenerator);
  }

  /**
   * Services held as fields.
   *
   * @param clientService the client service
   * @param tokenService the token store
   * @param tokenPolicy the token policy
   * @param tokenGenerator the token generator
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  record Simple<TClient extends Client, TUser extends User>(
      ClientService<TClient, TUser> clientService,
      TokenStore<TClient, TUser> tokenService,
      TokenPolicy<TClient, TUser> tokenPolicy,
      TokenGenerator<TClient, TUser> tokenGenerator)
      implements GrantServices<TClient, TUser> {}
}
