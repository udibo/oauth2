package com.udibo.oauth2;

/**
 * The services {@link AuthorizationCodeGrant} reads: the core services with a token store that
 * exchanges codes atomically, and the authorization code service.
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public interface AuthorizationCodeGrantServices<C extends Client, U extends User>
    extends GrantServices<C, U> {
  /**
   * Persists tokens and exchanges codes.
   *
   * @return the token store
   */
  @Override
  AuthorizationCodeTokenStore<C, U> tokenService();

  /**
   * Issues and claims authorization codes.
   *
   * @return the code service
   */
  AuthorizationCodeService<C, U> authorizationCodeService();

  /**
   * Services from five parts.
   *
   * @param clientService the client service
   * @param tokenService the token store
   * @param tokenPolicy the token policy
   * @param tokenGenerator the token generator
   * @param authorizationCodeService the code service
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the services
   */
  static <C extends Client, U extends User> AuthorizationCodeGrantServices<C, U> of(
      ClientService<C, U> clientService,
      AuthorizationCodeTokenStore<C, U> tokenService,
      TokenPolicy<C, U> tokenPolicy,
      TokenGenerator<C, U> tokenGenerator,
      AuthorizationCodeService<C, U> authorizationCodeService) {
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
   * @param <C> the application's client type
   * @param <U> the application's user type
   */
  record Simple<C extends Client, U extends User>(
      ClientService<C, U> clientService,
      AuthorizationCodeTokenStore<C, U> tokenService,
      TokenPolicy<C, U> tokenPolicy,
      TokenGenerator<C, U> tokenGenerator,
      AuthorizationCodeService<C, U> authorizationCodeService)
      implements AuthorizationCodeGrantServices<C, U> {}
}
