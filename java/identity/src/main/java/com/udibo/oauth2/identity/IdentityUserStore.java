package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.util.Map;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * App-owned user storage the identity flows orchestrate. Implement it over your own database; the
 * flows only address users by opaque id, so the tables stay yours.
 *
 * @param <TUser> the application's user type
 */
public interface IdentityUserStore<TUser extends IdentityUser> {
  /**
   * Creates a user from a sign-up profile (the application's own fields; validate them) and the
   * hashed password credential.
   *
   * @param profile the sign-up fields
   * @param credential the hashed password
   * @return the new user
   * @throws Exception when the profile is refused (for example {@link
   *     IdentityErrorCode#IDENTIFIER_TAKEN}) or the store fails
   */
  TUser create(Map<String, Object> profile, PasswordCredential credential) throws Exception;

  /**
   * Finds a user by a sign-in identifier (email, username or phone). An identifier must reach at
   * most one account: when one account's login may equal another's email, refuse that in {@link
   * #create}. The service never calls this with an empty identifier.
   *
   * @param identifier the identifier
   * @return the user, or empty
   * @throws Exception when the store fails
   */
  Optional<TUser> findByIdentifier(String identifier) throws Exception;

  /**
   * Finds a user by email, for password-reset and sign-in link requests. Also called when a mailed
   * reset, sign-in or unlock link is redeemed: the link works only while this still resolves the
   * address it was sent to to the same user.
   *
   * @param email the address
   * @return the user, or empty
   * @throws Exception when the store fails
   */
  Optional<TUser> findByEmail(String email) throws Exception;

  /**
   * The email address stored for a user, the one {@link #findByEmail} matched. Requests mail and
   * bind their credential to this address rather than the string the requester typed. Empty when
   * the user has no address; nothing is mailed then.
   *
   * @param user the user
   * @return the stored address, or empty
   * @throws Exception when the store fails; treated like a failed mint
   */
  Optional<String> emailOf(TUser user) throws Exception;

  /**
   * The user's stored password credential. Must reflect every write committed before a {@link
   * #replaceCredential} call returned {@code false}: read the primary, never a cache or a lagging
   * replica.
   *
   * @param userId the user
   * @return the credential, or empty
   * @throws Exception when the store fails
   */
  Optional<PasswordCredential> getCredential(String userId) throws Exception;

  /**
   * Replaces the user's password credential.
   *
   * @param userId the user
   * @param credential the new credential
   * @throws Exception when the store fails
   */
  void setCredential(String userId, PasswordCredential credential) throws Exception;

  /**
   * Completes a password reset in one transaction: replaces the credential, drops any imported
   * hash, and revokes every session of the user. On a throw, none of the three may have happened.
   *
   * @param userId the user
   * @param credential the new credential
   * @return the number of sessions revoked
   * @throws Exception when any step fails
   */
  int resetCredential(String userId, PasswordCredential credential) throws Exception;

  /**
   * Atomically replaces the credential only if it still equals {@code expected} (compare with
   * {@link PasswordCredential#sameAs}). A {@code null} {@code expected} expects no native
   * credential, for an imported-password upgrade; then {@code binding} names the imported hash that
   * was verified, and the write happens only while the stored imported hash still equals it.
   * Compare in the same database operation as the write, never read then write.
   *
   * @param userId the user
   * @param expected the credential that must still be stored, or {@code null} for none
   * @param credential the new credential
   * @param binding the imported hash that must still be stored, or {@code null}
   * @return whether the credential was replaced
   * @throws Exception when the store fails
   */
  boolean replaceCredential(
      String userId,
      @Nullable PasswordCredential expected,
      PasswordCredential credential,
      @Nullable ReplaceCredentialBinding binding)
      throws Exception;

  /**
   * Marks the user's email verified, only while the user's current email still equals {@code email}
   * when one is given. Must be idempotent: it runs before the single-use token is spent.
   *
   * @param userId the user
   * @param email the address the verification token was issued for, or {@code null}
   * @throws Exception when the store fails
   */
  void markEmailVerified(String userId, @Nullable String email) throws Exception;

  /**
   * The user's imported foreign password hash (a PHC string), or empty once migrated or never
   * imported. Only consulted when the service has legacy verifiers.
   *
   * @param userId the user
   * @return the imported hash, or empty
   * @throws Exception when the store fails
   */
  Optional<Secret> getLegacyCredential(String userId) throws Exception;

  /**
   * Drops the user's imported foreign hash once it is superseded. Idempotent; a store that never
   * imported passwords does nothing.
   *
   * @param userId the user
   * @throws Exception when the store fails
   */
  void clearLegacyCredential(String userId) throws Exception;
}
