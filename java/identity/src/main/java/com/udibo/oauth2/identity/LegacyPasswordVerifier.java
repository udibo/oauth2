package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;

/**
 * A verifier for one foreign password-hash format, for importing accounts without a password reset:
 * keep each imported user's foreign hash, verify it on their first sign-in, and on a match hash the
 * password again into the native format. The first verifier in the identity service's list whose
 * {@link #canVerify} accepts the stored hash is asked to {@link #verify} it.
 *
 * <p>A slow hash holds the calling thread, and a memory-hard one allocates its memory cost per
 * check: bound how many checks run at once, as the built-in verifiers do.
 */
public interface LegacyPasswordVerifier {
  /**
   * A stable name for the format, such as {@code bcrypt}, reported on the {@code password.upgraded}
   * event.
   *
   * @return the id
   */
  String id();

  /**
   * A cheap check of whether this verifier recognizes the stored hash. Answer {@code false} for
   * anything unrecognized or malformed, and never throw.
   *
   * @param phc the stored hash
   * @return whether {@link #verify} can check it
   */
  boolean canVerify(Secret phc);

  /**
   * Verifies a password against the stored hash, only after {@link #canVerify} accepted it. Answer
   * {@code false} on a mismatch, a malformed hash or any failure after the password left the
   * process, and compare in constant time.
   *
   * @param password the password presented
   * @param phc the stored hash
   * @return whether it matches
   * @throws PasswordNotCheckedException only when the password was never checked
   * @throws Exception when verification fails; the identity service treats it as a mismatch
   */
  boolean verify(Secret password, Secret phc) throws Exception;
}
