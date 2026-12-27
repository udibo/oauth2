package com.udibo.oauth2;

/**
 * The services {@link RefreshTokenGrant} reads: the core services with a token store that rotates
 * refresh tokens.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface RefreshTokenGrantServices<TClient extends Client, TUser extends User>
    extends GrantServices<TClient, TUser> {
  /**
   * Persists and rotates tokens.
   *
   * @return the token store
   */
  @Override
  RefreshTokenStore<TClient, TUser> tokenService();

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
  static <TClient extends Client, TUser extends User> RefreshTokenGrantServices<TClient, TUser> of(
      ClientService<TClient, TUser> clientService,
      RefreshTokenStore<TClient, TUser> tokenService,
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
      RefreshTokenStore<TClient, TUser> tokenService,
      TokenPolicy<TClient, TUser> tokenPolicy,
      TokenGenerator<TClient, TUser> tokenGenerator)
      implements RefreshTokenGrantServices<TClient, TUser> {}
}
