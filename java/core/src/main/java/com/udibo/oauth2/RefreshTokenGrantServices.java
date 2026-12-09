package com.udibo.oauth2;

/**
 * The services {@link RefreshTokenGrant} reads: the core services with a token store that rotates
 * refresh tokens.
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public interface RefreshTokenGrantServices<C extends Client, U extends User>
    extends GrantServices<C, U> {
  /**
   * Persists and rotates tokens.
   *
   * @return the token store
   */
  @Override
  RefreshTokenStore<C, U> tokenService();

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
  static <C extends Client, U extends User> RefreshTokenGrantServices<C, U> of(
      ClientService<C, U> clientService,
      RefreshTokenStore<C, U> tokenService,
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
      RefreshTokenStore<C, U> tokenService,
      TokenPolicy<C, U> tokenPolicy,
      TokenGenerator<C, U> tokenGenerator)
      implements RefreshTokenGrantServices<C, U> {}
}
