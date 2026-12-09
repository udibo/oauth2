package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;

/**
 * The password-hasher seam. {@link PasswordIdentityService} is the built-in PBKDF2 implementation;
 * implement this to plug in Argon2, scrypt or a hardware-backed hasher.
 *
 * <p>The identity flows call {@link #needsRehash} after a password verifies and, when it answers
 * {@code true}, hash the just-verified password again and persist it through the user store.
 * Hashing takes tens of milliseconds of CPU by design and runs on the calling thread.
 */
public interface PasswordHasher {
  /**
   * Hashes a new password into a credential to store.
   *
   * @param password the password
   * @return the credential
   * @throws Exception when hashing fails
   */
  PasswordCredential hash(Secret password) throws Exception;

  /**
   * Whether the password matches the stored credential. Compare in constant time, and answer {@code
   * false} rather than throw for a credential you cannot verify.
   *
   * @param password the password presented
   * @param credential the stored credential
   * @return whether it matches
   * @throws Exception when verification fails
   */
  boolean verify(Secret password, PasswordCredential credential) throws Exception;

  /**
   * Whether a stored credential is weaker than what this hasher mints today. Consulted only for a
   * credential that has just verified; answer {@code false} to opt out of rehash on sign-in.
   *
   * @param credential the stored credential
   * @return whether to hash the password again
   */
  boolean needsRehash(PasswordCredential credential);
}
