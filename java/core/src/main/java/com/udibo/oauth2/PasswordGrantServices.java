package com.udibo.oauth2;

/**
 * The services the {@link PasswordGrant} reads: the core grant services plus the user service that
 * checks the resource owner's credentials.
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public interface PasswordGrantServices<C extends Client, U extends User>
    extends GrantServices<C, U> {
  /**
   * Looks up and authenticates users.
   *
   * @return the user service
   */
  UserService<U> userService();

  /**
   * Services from five parts.
   *
   * @param clientService the client service
   * @param tokenService the token store
   * @param tokenPolicy the token policy
   * @param tokenGenerator the token generator
   * @param userService the user service
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the services
   */
  static <C extends Client, U extends User> PasswordGrantServices<C, U> of(
      ClientService<C, U> clientService,
      TokenStore<C, U> tokenService,
      TokenPolicy<C, U> tokenPolicy,
      TokenGenerator<C, U> tokenGenerator,
      UserService<U> userService) {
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
   * @param <C> the application's client type
   * @param <U> the application's user type
   */
  record Simple<C extends Client, U extends User>(
      ClientService<C, U> clientService,
      TokenStore<C, U> tokenService,
      TokenPolicy<C, U> tokenPolicy,
      TokenGenerator<C, U> tokenGenerator,
      UserService<U> userService)
      implements PasswordGrantServices<C, U> {}
}
