package com.udibo.oauth2.testing.contract;

/**
 * The point inside a store's {@code exchangeCode} at which {@link CodeExchangeContract} holds an
 * exchange. Wire it into a test build of the store.
 */
@FunctionalInterface
public interface CodeExchangeBarriers {
  /**
   * Call this inside {@code exchangeCode} after claiming the code and before persisting the token,
   * still inside the atomic step: within the transaction and holding the code's lock. When it
   * throws, fail the exchange as a failed insert would: leave the code claimable, persist nothing,
   * and throw or answer {@code Claimed}.
   *
   * @throws Exception when the suite forces the insert to fail
   */
  void afterClaim() throws Exception;
}
