package com.udibo.oauth2.identity;

import java.util.Optional;

/**
 * App-owned, short-lived storage for passkey ceremony challenges. {@link #take} must be atomic
 * (Redis {@code GETDEL}, {@code DELETE ... RETURNING}): that is what makes each challenge
 * single-use under concurrent submission. Expire entries yourself at or after {@link
 * PasskeyChallenge#expiresAt()}. {@code MemoryPasskeyChallengeStore} in the testing artifact serves
 * tests and local development.
 */
public interface PasskeyChallengeStore {
  /**
   * Stores a challenge under an unguessable ceremony id.
   *
   * @param ceremonyId the ceremony id
   * @param challenge the challenge
   * @throws Exception when the store fails
   */
  void put(String ceremonyId, PasskeyChallenge challenge) throws Exception;

  /**
   * Atomically removes and returns the challenge.
   *
   * @param ceremonyId the ceremony id
   * @return the challenge, or empty when absent
   * @throws Exception when the store fails
   */
  Optional<PasskeyChallenge> take(String ceremonyId) throws Exception;
}
