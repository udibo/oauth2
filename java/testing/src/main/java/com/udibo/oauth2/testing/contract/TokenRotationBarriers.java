package com.udibo.oauth2.testing.contract;

/**
 * The point inside a store's {@code rotate} at which {@link TokenRotationContract} holds a
 * rotation. Wire it into a test build of the store.
 */
@FunctionalInterface
public interface TokenRotationBarriers {
  /**
   * Call this inside {@code rotate} after claiming the parent and before persisting the successor,
   * still inside the atomic step: within the transaction and holding the family's lock. When it
   * throws, fail the rotation as a failed insert would: leave the parent live, persist nothing, and
   * throw or answer {@code null}.
   *
   * @throws Exception when the suite forces the insert to fail
   */
  void afterClaim() throws Exception;
}
