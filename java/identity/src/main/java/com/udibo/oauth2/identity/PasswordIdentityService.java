package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;

/**
 * Hashes and verifies passwords with PBKDF2-SHA-256 and a constant-time digest comparison.
 * Construct once and reuse.
 *
 * <p>Verification reads the work factor off the credential, so credentials minted under an older
 * default keep verifying; {@link #needsRehash} says when one is due for an upgrade.
 *
 * <pre>{@code
 * PasswordIdentityService passwords = new PasswordIdentityService();
 * PasswordCredential credential = passwords.hash(password);
 * if (passwords.verify(password, credential) && passwords.needsRehash(credential)) {
 *   store.setCredential(userId, passwords.hash(password));
 * }
 * }</pre>
 */
public final class PasswordIdentityService implements PasswordHasher {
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
      throw new IllegalArgumentException("iterations must be at least 1");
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
    return new PasswordCredential(
        Passwords.hashPassword(password, salt, iterations),
        Secret.of(salt),
        new PasswordHashParams(Passwords.PBKDF2_SHA256, iterations));
  }

  /**
   * Verifies a password at the credential's own work factor. Answers {@code false} for a credential
   * recorded under another algorithm.
   */
  @Override
  public boolean verify(Secret password, PasswordCredential credential) {
    PasswordHashParams params = credential.params();
    if (params != null && !params.algorithm().equals(Passwords.PBKDF2_SHA256)) {
      return false;
    }
    return Passwords.verifyPassword(
        password,
        credential.salt().expose(),
        credential.hash(),
        params == null ? Passwords.LEGACY_PBKDF2_ITERATIONS : params.iterations());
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
