package com.udibo.oauth2;

/**
 * The services the {@link PasswordGrant} reads: the core grant services plus the user service that
 * checks the resource owner's credentials.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface PasswordGrantServices<TClient extends Client, TUser extends User>
    extends GrantServices<TClient, TUser> {
  /**
   * Looks up and authenticates users.
   *
   * @return the user service
   */
  UserService<TUser> userService();

  /**
   * Services from five parts.
   *
   * @param clientService the client service
   * @param tokenService the token store
   * @param tokenPolicy the token policy
   * @param tokenGenerator the token generator
   * @param userService the user service
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the services
   */
  static <TClient extends Client, TUser extends User> PasswordGrantServices<TClient, TUser> of(
      ClientService<TClient, TUser> clientService,
      TokenStore<TClient, TUser> tokenService,
      TokenPolicy<TClient, TUser> tokenPolicy,
      TokenGenerator<TClient, TUser> tokenGenerator,
      UserService<TUser> userService) {
    return new Simple<>(clientService, tokenService, tokenPolicy, tokenGenerator, userService);
  }

  /**
   * Services held as fields.
   *
   * @param clientService the client service
   * @param tokenService the token store
   * @param tokenPolicy the token policy
   * @param tokenGenerator the token generator
   * @param userService the user service
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  record Simple<TClient extends Client, TUser extends User>(
      ClientService<TClient, TUser> clientService,
      TokenStore<TClient, TUser> tokenService,
      TokenPolicy<TClient, TUser> tokenPolicy,
      TokenGenerator<TClient, TUser> tokenGenerator,
      UserService<TUser> userService)
      implements PasswordGrantServices<TClient, TUser> {}
}
