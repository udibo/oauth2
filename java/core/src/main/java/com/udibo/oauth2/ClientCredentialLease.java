package com.udibo.oauth2;

import org.jspecify.annotations.Nullable;

/**
 * Exclusive use of one stored credential, from {@link ClientCredentialStore#acquire} until {@link
 * #close}. A successful {@link #replace} commits before it returns, whether or not the lease is
 * closed afterwards; a failed one commits nothing. An implementation fences a lease that has lost
 * its exclusivity (closed, or expired in shared storage), so its writes fail.
 */
public interface ClientCredentialLease extends AutoCloseable {
  /**
   * Reads the complete stored credential.
   *
   * @return the credential, or {@code null} when none is stored
   * @throws Exception when the store fails or the lease is no longer held
   */
  @Nullable ClientToken load() throws Exception;

  /**
   * Atomically replaces the complete stored credential.
   *
   * @param token the new credential, or {@code null} to delete it
   * @throws Exception when the store fails or the lease is no longer held
   */
  void replace(@Nullable ClientToken token) throws Exception;

  /** Gives up the lease. Closing it again does nothing. */
  @Override
  void close();
}
