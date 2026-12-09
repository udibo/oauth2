package com.udibo.oauth2;

/**
 * The core services every grant needs: client lookup and authentication, token storage, the policy
 * that decides scope and expiry, and the generator that mints token strings. A grant that needs
 * more defines its own services interface extending this one, and the server's services implement
 * every grant's.
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public interface GrantServices<C extends Client, U extends User> {
  /**
   * Looks up and authenticates clients presenting a token request.
   *
   * @return the client service
   */
  ClientService<C, U> clientService();

  /**
   * Persists access and refresh tokens.
   *
   * @return the token store
   */
  TokenStore<C, U> tokenService();

  /**
   * Decides the scope and expiries of issued tokens.
   *
   * @return the token policy
   */
  TokenPolicy<C, U> tokenPolicy();

  /**
   * Mints access and refresh token strings.
   *
   * @return the token generator
   */
  TokenGenerator<C, U> tokenGenerator();

  /**
   * Services from four parts.
   *
   * @param clientService the client service
   * @param tokenService the token store
   * @param tokenPolicy the token policy
   * @param tokenGenerator the token generator
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the services
   */
  static <C extends Client, U extends User> GrantServices<C, U> of(
      ClientService<C, U> clientService,
      TokenStore<C, U> tokenService,
      TokenPolicy<C, U> tokenPolicy,
      TokenGenerator<C, U> tokenGenerator) {
    return new Simple<>(clientService, tokenService, tokenPolicy, tokenGenerator);
  }

  /**
   * Services held as fields.
   *
   * @param clientService the client service
   * @param tokenService the token store
   * @param tokenPolicy the token policy
   * @param tokenGenerator the token generator
   * @param <C> the application's client type
   * @param <U> the application's user type
   */
  record Simple<C extends Client, U extends User>(
      ClientService<C, U> clientService,
      TokenStore<C, U> tokenService,
      TokenPolicy<C, U> tokenPolicy,
      TokenGenerator<C, U> tokenGenerator)
      implements GrantServices<C, U> {}
}
