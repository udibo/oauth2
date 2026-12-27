package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.DeviceAuthorizationService;
import com.udibo.oauth2.DeviceCodeTokenStore;
import com.udibo.oauth2.User;
import java.util.Objects;

/**
 * The services one case of {@link DeviceCodeExchangeContract} runs against.
 *
 * @param deviceAuthorizationService the device store {@code exchangeDeviceCode} claims from
 * @param tokenService the token store under test
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 * @param <TStore> the store type
 */
public record DeviceCodeExchangeContractServices<
    TClient extends Client,
    TUser extends User,
    TStore extends DeviceCodeTokenStore<TClient, TUser>>(
    DeviceAuthorizationService<TClient, TUser> deviceAuthorizationService, TStore tokenService) {
  /** Checks both services. */
  public DeviceCodeExchangeContractServices {
    Objects.requireNonNull(deviceAuthorizationService, "deviceAuthorizationService");
    Objects.requireNonNull(tokenService, "tokenService");
  }
}
