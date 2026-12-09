package com.udibo.oauth2;

/**
 * The services the device authorization grant needs: the shared ones, a {@link
 * DeviceCodeTokenStore} and a {@link DeviceAuthorizationService}.
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public interface DeviceAuthorizationGrantServices<C extends Client, U extends User>
    extends GrantServices<C, U> {
  /**
   * The token store, which redeems an approved device code and saves its token in one step.
   *
   * @return the token store
   */
  @Override
  DeviceCodeTokenStore<C, U> tokenService();

  /**
   * Generates, stores and polls device and user codes.
   *
   * @return the device authorization service
   */
  DeviceAuthorizationService<C, U> deviceAuthorizationService();

  /**
   * The services from their parts.
   *
   * @param clientService the client service
   * @param tokenService the token store
   * @param tokenPolicy the token policy
   * @param tokenGenerator the token generator
   * @param deviceAuthorizationService the device authorization service
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the services
   */
  static <C extends Client, U extends User> DeviceAuthorizationGrantServices<C, U> of(
      ClientService<C, U> clientService,
      DeviceCodeTokenStore<C, U> tokenService,
      TokenPolicy<C, U> tokenPolicy,
      TokenGenerator<C, U> tokenGenerator,
      DeviceAuthorizationService<C, U> deviceAuthorizationService) {
    return new Simple<>(
        clientService, tokenService, tokenPolicy, tokenGenerator, deviceAuthorizationService);
  }

  /**
   * The services as a record.
   *
   * @param clientService the client service
   * @param tokenService the token store
   * @param tokenPolicy the token policy
   * @param tokenGenerator the token generator
   * @param deviceAuthorizationService the device authorization service
   * @param <C> the application's client type
   * @param <U> the application's user type
   */
  record Simple<C extends Client, U extends User>(
      ClientService<C, U> clientService,
      DeviceCodeTokenStore<C, U> tokenService,
      TokenPolicy<C, U> tokenPolicy,
      TokenGenerator<C, U> tokenGenerator,
      DeviceAuthorizationService<C, U> deviceAuthorizationService)
      implements DeviceAuthorizationGrantServices<C, U> {}
}
