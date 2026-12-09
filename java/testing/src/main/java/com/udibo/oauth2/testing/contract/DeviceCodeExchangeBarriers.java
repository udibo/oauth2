package com.udibo.oauth2.testing.contract;

/**
 * The point inside a store's {@code exchangeDeviceCode} at which {@link DeviceCodeExchangeContract}
 * holds an exchange. Wire it into a test build of the store.
 */
@FunctionalInterface
public interface DeviceCodeExchangeBarriers {
  /**
   * Call this inside {@code exchangeDeviceCode} after claiming the authorization and before
   * persisting the token, still inside the atomic step. When it throws, fail the exchange as a
   * failed insert would: leave the authorization claimable, persist nothing, and throw or answer
   * {@code Claimed}.
   *
   * @throws Exception when the suite forces the insert to fail
   */
  void afterClaim() throws Exception;
}
