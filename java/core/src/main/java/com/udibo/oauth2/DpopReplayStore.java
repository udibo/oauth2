package com.udibo.oauth2;

import java.time.Instant;

/**
 * Remembers spent DPoP proofs, so each proof is accepted once (RFC 9449 section 11.1). Shared by
 * every instance that verifies proofs for the same audience.
 */
@FunctionalInterface
public interface DpopReplayStore {
  /**
   * Spends a key atomically: of any number of concurrent calls with one live key, exactly one
   * returns {@code true}. A key whose record has expired may be spent again.
   *
   * @param key the proof's key thumbprint and {@code jti}, joined by {@code :}
   * @param expiresAt when the record may be forgotten
   * @return whether this call spent the key
   * @throws Exception when the store fails
   */
  boolean spend(String key, Instant expiresAt) throws Exception;
}
