package com.udibo.oauth2;

/**
 * The services the device authorization grant needs: the shared ones, a {@link
 * DeviceCodeTokenStore} and a {@link DeviceAuthorizationService}.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface DeviceAuthorizationGrantServices<TClient extends Client, TUser extends User>
    extends GrantServices<TClient, TUser> {
  /**
   * The token store, which redeems an approved device code and saves its token in one step.
   *
   * @return the token store
   */
  @Override
  DeviceCodeTokenStore<TClient, TUser> tokenService();

  /**
   * Generates, stores and polls device and user codes.
   *
   * @return the device authorization service
   */
  DeviceAuthorizationService<TClient, TUser> deviceAuthorizationService();

  /**
   * The services from their parts.
   *
   * @param clientService the client service
   * @param tokenService the token store
   * @param tokenPolicy the token policy
   * @param tokenGenerator the token generator
   * @param deviceAuthorizationService the device authorization service
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the services
   */
  static <TClient extends Client, TUser extends User>
      DeviceAuthorizationGrantServices<TClient, TUser> of(
          ClientService<TClient, TUser> clientService,
          DeviceCodeTokenStore<TClient, TUser> tokenService,
          TokenPolicy<TClient, TUser> tokenPolicy,
          TokenGenerator<TClient, TUser> tokenGenerator,
          DeviceAuthorizationService<TClient, TUser> deviceAuthorizationService) {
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
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  record Simple<TClient extends Client, TUser extends User>(
      ClientService<TClient, TUser> clientService,
      DeviceCodeTokenStore<TClient, TUser> tokenService,
      TokenPolicy<TClient, TUser> tokenPolicy,
      TokenGenerator<TClient, TUser> tokenGenerator,
      DeviceAuthorizationService<TClient, TUser> deviceAuthorizationService)
      implements DeviceAuthorizationGrantServices<TClient, TUser> {}
}
