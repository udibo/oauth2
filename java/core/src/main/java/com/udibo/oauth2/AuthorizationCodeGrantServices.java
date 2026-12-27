package com.udibo.oauth2;

/**
 * The services {@link AuthorizationCodeGrant} reads: the core services with a token store that
 * exchanges codes atomically, and the authorization code service.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface AuthorizationCodeGrantServices<TClient extends Client, TUser extends User>
    extends GrantServices<TClient, TUser> {
  /**
   * Persists tokens and exchanges codes.
   *
   * @return the token store
   */
  @Override
  AuthorizationCodeTokenStore<TClient, TUser> tokenService();

  /**
   * Issues and claims authorization codes.
   *
   * @return the code service
   */
  AuthorizationCodeService<TClient, TUser> authorizationCodeService();

  /**
   * Services from five parts.
   *
   * @param clientService the client service
   * @param tokenService the token store
   * @param tokenPolicy the token policy
   * @param tokenGenerator the token generator
   * @param authorizationCodeService the code service
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the services
   */
  static <TClient extends Client, TUser extends User>
      AuthorizationCodeGrantServices<TClient, TUser> of(
          ClientService<TClient, TUser> clientService,
          AuthorizationCodeTokenStore<TClient, TUser> tokenService,
          TokenPolicy<TClient, TUser> tokenPolicy,
          TokenGenerator<TClient, TUser> tokenGenerator,
          AuthorizationCodeService<TClient, TUser> authorizationCodeService) {
    return new Simple<>(
        clientService, tokenService, tokenPolicy, tokenGenerator, authorizationCodeService);
  }

  /**
   * Services held as fields.
   *
   * @param clientService the client service
   * @param tokenService the token store
   * @param tokenPolicy the token policy
   * @param tokenGenerator the token generator
   * @param authorizationCodeService the code service
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  record Simple<TClient extends Client, TUser extends User>(
      ClientService<TClient, TUser> clientService,
      AuthorizationCodeTokenStore<TClient, TUser> tokenService,
      TokenPolicy<TClient, TUser> tokenPolicy,
      TokenGenerator<TClient, TUser> tokenGenerator,
      AuthorizationCodeService<TClient, TUser> authorizationCodeService)
      implements AuthorizationCodeGrantServices<TClient, TUser> {}
}
