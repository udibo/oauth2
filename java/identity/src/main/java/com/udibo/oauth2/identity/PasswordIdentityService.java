package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;

/**
 * Hashes and verifies passwords with PBKDF2-SHA-256 and a constant-time digest comparison.
 * Construct once and reuse.
 *
 * <p>Verification reads the work factor off the credential, so credentials minted under an older
 * default keep verifying; {@link #needsRehash} says when one is due for an upgrade.
 *
 * {@snippet class="com.udibo.oauth2.identity.snippets.IdentitySnippets" region="passwords"}
 */
public final class PasswordIdentityService implements PasswordHasher {
  private static final String PBKDF2_EQUALIZATION_SALT = "00000000000000000000000000000000";
  private final int iterations;

  /** Mints at {@link Passwords#DEFAULT_PBKDF2_ITERATIONS}. */
  public PasswordIdentityService() {
    this(Passwords.DEFAULT_PBKDF2_ITERATIONS);
  }

  /**
   * Mints at the given iteration count. Raising it costs sign-in latency and makes every older
   * credential report {@link #needsRehash}.
   *
   * @param iterations the PBKDF2 iteration count, at least 1
   */
  public PasswordIdentityService(int iterations) {
    if (iterations < 1) {
      throw new IllegalArgumentException("iterations must be positive");
    }
    this.iterations = iterations;
  }

  /**
   * The iteration count new credentials are minted at.
   *
   * @return the iteration count
   */
  public int iterations() {
    return iterations;
  }

  @Override
  public PasswordCredential hash(Secret password) {
    String salt = Passwords.generateSalt();
    Secret hash = Passwords.hashPassword(password, salt, iterations);
    spendRemainingWork(password, iterations);
    return new PasswordCredential(
        hash, Secret.of(salt), new PasswordHashParams(Passwords.PBKDF2_SHA256, iterations));
  }

  /**
   * Verifies a password at the credential's own work factor, then fills to the same two-derivation
   * budget used for new hashes. Answers {@code false} for a credential recorded under another
   * algorithm.
   */
  @Override
  public boolean verify(Secret password, PasswordCredential credential) {
    PasswordHashParams params = credential.params();
    if (params != null
        && (!params.algorithm().equals(Passwords.PBKDF2_SHA256)
            || params.settings() != null
            || params.iterations() < 1
            || params.iterations() > Math.max(10_000_000, iterations))) {
      spendRemainingWork(password, 0);
      return false;
    }
    int completedIterations =
        params == null ? Passwords.LEGACY_PBKDF2_ITERATIONS : params.iterations();
    boolean verified =
        Passwords.verifyPassword(
            password, credential.salt().expose(), credential.hash(), completedIterations);
    spendRemainingWork(password, completedIterations);
    return verified;
  }

  static int remainingIterations(int currentIterations, int completedIterations) {
    if (completedIterations <= 0) {
      return currentIterations;
    }
    if (completedIterations > currentIterations) {
      return 0;
    }
    return currentIterations - completedIterations + 1;
  }

  private void spendRemainingWork(Secret password, int completedIterations) {
    int remainingIterations = remainingIterations(iterations, completedIterations);
    if (remainingIterations > 0) {
      Passwords.hashPassword(password, PBKDF2_EQUALIZATION_SALT, remainingIterations);
    }
  }

  @Override
  public boolean needsRehash(PasswordCredential credential) {
    PasswordHashParams params = credential.params();
    if (params == null) {
      return Passwords.LEGACY_PBKDF2_ITERATIONS < iterations;
    }
    return !params.algorithm().equals(Passwords.PBKDF2_SHA256) || params.iterations() < iterations;
  }

  @Override
  public String toString() {
    return "PasswordIdentityService[iterations=" + iterations + "]";
  }
}
