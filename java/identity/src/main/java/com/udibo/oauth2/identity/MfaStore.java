package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.util.List;
import java.util.Optional;

/**
 * App-owned storage for {@link MfaService}, keyed by user id. Encrypt the secrets at rest however
 * your app seals secrets: they are symmetric keys, not hashes. {@code MemoryMfaStore} in the
 * testing artifact serves tests and local development.
 *
 * <p>Three methods are the design's concurrency guards and must be atomic (a conditional update or
 * delete, never a read-then-write): {@link #activateTotp}, {@link #advanceLastStep} and {@link
 * #consumeRecoveryHash}.
 */
public interface MfaStore {
  /**
   * The user's TOTP record.
   *
   * @param userId the account
   * @return the record, or empty when none exists
   * @throws Exception when the store fails
   */
  Optional<MfaTotpRecord> getTotp(String userId) throws Exception;

  /**
   * Saves a pending secret, keeping any active credential. A repeat call replaces the previous
   * pending secret.
   *
   * @param userId the account
   * @param secretBase32 the pending secret
   * @throws Exception when the store fails
   */
  void setPendingTotp(String userId, Secret secretBase32) throws Exception;

  /**
   * Promotes the pending secret to active, atomically and only while the stored pending secret
   * still equals {@code secretBase32}: sets the active secret and {@code lastStep}, clears the
   * pending value and answers {@code true}. Answers {@code false}, changing nothing, when the
   * pending secret is missing or a newer enrollment replaced it.
   *
   * @param userId the account
   * @param secretBase32 the secret the confirmation code was verified against
   * @param lastStep the step the confirmation code matched
   * @return whether the secret was activated
   * @throws Exception when the store fails
   */
  boolean activateTotp(String userId, Secret secretBase32, long lastStep) throws Exception;

  /**
   * Deletes the user's TOTP record, active and pending. A no-op for a user with none.
   *
   * @param userId the account
   * @throws Exception when the store fails
   */
  void clearTotp(String userId) throws Exception;

  /**
   * Advances the replay guard atomically: stores {@code step} and answers {@code true} only when it
   * is greater than the stored {@code lastStep} (such as {@code UPDATE ... SET last_step = $step
   * WHERE last_step < $step}). Answers {@code false} otherwise, and for a user with no record.
   *
   * @param userId the account
   * @param step the matched step
   * @return whether the step was spent by this call
   * @throws Exception when the store fails
   */
  boolean advanceLastStep(String userId, long step) throws Exception;

  /**
   * The user's unused recovery-code hashes.
   *
   * @param userId the account
   * @return the hashes; empty when none
   * @throws Exception when the store fails
   */
  List<String> getRecoveryHashes(String userId) throws Exception;

  /**
   * Replaces the user's recovery-code hashes with exactly this set: initial issue, regeneration and
   * disable (an empty list). The service issues codes only once the credential is active, so a
   * store may keep the hashes on the credential's record and drop a write for a user without one.
   *
   * @param userId the account
   * @param hashes the new set
   * @throws Exception when the store fails
   */
  void setRecoveryHashes(String userId, List<String> hashes) throws Exception;

  /**
   * Deletes one stored hash atomically and answers whether it existed (such as {@code DELETE ...
   * WHERE user_id = $user AND hash = $hash}, checking the row count). This makes a recovery code
   * single-use under concurrent redemption.
   *
   * @param userId the account
   * @param hash the hash to burn
   * @return whether it was stored
   * @throws Exception when the store fails
   */
  boolean consumeRecoveryHash(String userId, String hash) throws Exception;
}
