package com.udibo.oauth2;

/**
 * Holds the credentials of {@link ClientSession}s opened with {@link DirectClient#openSession}.
 *
 * <p>An implementation serializes every operation for one key, across instances and processes, from
 * {@link #acquire} until the lease is closed. It protects the stored secrets at rest.
 */
@FunctionalInterface
public interface ClientCredentialStore {
  /**
   * Waits for exclusive use of a key's credential.
   *
   * @param key the credential's key
   * @return the lease, which the caller closes
   * @throws InterruptedException when the wait is interrupted
   * @throws Exception when the store fails
   */
  ClientCredentialLease acquire(ClientCredentialKey key) throws Exception;
}
