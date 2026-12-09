package com.udibo.oauth2;

import java.util.Objects;

/**
 * Names a stored {@link DeviceAuthorization} by one of its codes: the device code the device polls
 * with, or the user code the user enters. A verification page names the authorization by its user
 * code and the device code grant by its device code, since a store that keeps only code digests
 * cannot recover one code from the other.
 */
public sealed interface DeviceAuthorizationKey {
  /**
   * The key for a record a {@link DeviceAuthorizationService} returned: its device code when it
   * carries one, as a record from {@link DeviceAuthorizationService#getByDeviceCode} does,
   * otherwise its user code, as a record from {@link DeviceAuthorizationService#getByUserCode}
   * does.
   *
   * @param authorization the record
   * @return the key
   */
  static DeviceAuthorizationKey of(DeviceAuthorization<?, ?> authorization) {
    return authorization.deviceCode().isEmpty()
        ? new UserCode(authorization.userCode())
        : new DeviceCode(authorization.deviceCode());
  }

  /**
   * Names the authorization by its device code.
   *
   * @param deviceCode the device code
   */
  record DeviceCode(Secret deviceCode) implements DeviceAuthorizationKey {
    /** Checks the code. */
    public DeviceCode {
      Objects.requireNonNull(deviceCode, "deviceCode");
    }
  }

  /**
   * Names the authorization by its user code.
   *
   * @param userCode the user code
   */
  record UserCode(Secret userCode) implements DeviceAuthorizationKey {
    /** Checks the code. */
    public UserCode {
      Objects.requireNonNull(userCode, "userCode");
    }
  }
}
