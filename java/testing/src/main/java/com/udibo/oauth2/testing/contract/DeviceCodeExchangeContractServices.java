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
 * @param <C> the application's client type
 * @param <U> the application's user type
 * @param <S> the store type
 */
public record DeviceCodeExchangeContractServices<
    C extends Client, U extends User, S extends DeviceCodeTokenStore<C, U>>(
    DeviceAuthorizationService<C, U> deviceAuthorizationService, S tokenService) {
  /** Checks both services. */
  public DeviceCodeExchangeContractServices {
    Objects.requireNonNull(deviceAuthorizationService, "deviceAuthorizationService");
    Objects.requireNonNull(tokenService, "tokenService");
  }
}
