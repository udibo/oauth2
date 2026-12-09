package com.udibo.oauth2.identity;

import java.util.List;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * App-owned persistence for passkeys. {@code MemoryPasskeyStore} in the testing artifact serves
 * tests and local development; check yours by implementing {@code
 * com.udibo.oauth2.testing.contract.PasskeyStoreContract} in a JUnit test class. Public keys are
 * not secrets.
 *
 * <p>Two methods are concurrency guards and must be atomic: {@link #addPasskey} (credential-id
 * uniqueness and the per-user cap in one statement or transaction) and {@link #recordUse} (a
 * conditional update on the previous sign count).
 */
public interface PasskeyStore {
  /**
   * The user's passkeys, oldest first.
   *
   * @param userId the user
   * @param rpId only passkeys under this RP ID, or {@code null} for all of them
   * @return the passkeys
   * @throws Exception when the store fails
   */
  List<Passkey> listPasskeys(String userId, @Nullable String rpId) throws Exception;

  /**
   * The passkey with this credential id. The uniqueness {@link #addPasskey} enforces must span
   * everything this lookup searches, never narrower.
   *
   * @param credentialId the credential id
   * @return the passkey, or empty
   * @throws Exception when the store fails
   */
  Optional<Passkey> findPasskey(String credentialId) throws Exception;

  /**
   * Inserts the passkey unless its credential id already exists or the user already holds {@code
   * limit} passkeys.
   *
   * @param passkey the passkey
   * @param limit the most passkeys the user may hold
   * @return what happened
   * @throws Exception when the store fails
   */
  PasskeyAddResult addPasskey(Passkey passkey, int limit) throws Exception;

  /**
   * Records a sign-in (sign count, backup state, last-used time) only while the stored sign count
   * still equals {@link PasskeyUse#previousSignCount()}. Answers {@code false} when the passkey was
   * removed meanwhile, so a removed passkey cannot finish one last sign-in.
   *
   * @param credentialId the credential id
   * @param use the use
   * @return whether the row changed
   * @throws Exception when the store fails
   */
  boolean recordUse(String credentialId, PasskeyUse use) throws Exception;

  /**
   * Renames one of the user's passkeys.
   *
   * @param userId the owner
   * @param credentialId the credential id
   * @param name the new name
   * @return {@code false} when the passkey is not theirs
   * @throws Exception when the store fails
   */
  boolean renamePasskey(String userId, String credentialId, String name) throws Exception;

  /**
   * Deletes one of the user's passkeys.
   *
   * @param userId the owner
   * @param credentialId the credential id
   * @return {@code false} when the passkey is not theirs
   * @throws Exception when the store fails
   */
  boolean removePasskey(String userId, String credentialId) throws Exception;
}
