package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;

/** Read both native formats with an explicit migration policy. */
public final class MixedPasswordHasher implements PasswordHasher {
  private final Argon2idPasswordHasher argon = new Argon2idPasswordHasher();
  private final PasswordIdentityService pb;
  private final boolean writeArgon;
  private final boolean reverse;

  /** Write PBKDF2 while preserving any existing Argon2id records. */
  public MixedPasswordHasher() {
    this(false, false);
  }

  private MixedPasswordHasher(boolean writeArgon, boolean reverse) {
    this(writeArgon, reverse, new PasswordIdentityService());
  }

  private MixedPasswordHasher(boolean writeArgon, boolean reverse, PasswordIdentityService pb) {
    this.pb = pb;
    this.writeArgon = writeArgon;
    this.reverse = reverse;
  }

  /**
   * Keep a deployment's PBKDF2 cost during migration.
   *
   * @param iterations the configured PBKDF2 work factor
   * @return a hasher with the same migration direction
   */
  public MixedPasswordHasher withIterations(int iterations) {
    return new MixedPasswordHasher(writeArgon, reverse, new PasswordIdentityService(iterations));
  }

  /**
   * Upgrade verified PBKDF2 rows on sign-in.
   *
   * @return an Argon2id writer
   */
  public static MixedPasswordHasher writeArgon2id() {
    return new MixedPasswordHasher(true, false);
  }

  /**
   * Convert verified Argon2id rows to PBKDF2 on sign-in.
   *
   * @return a PBKDF2 writer with reverse migration enabled
   */
  public static MixedPasswordHasher migrateFromArgon2id() {
    return new MixedPasswordHasher(false, true);
  }

  @Override
  public PasswordCredential hash(Secret password) throws InterruptedException {
    return writeArgon ? argon.hash(password) : pb.hash(password);
  }

  @Override
  public boolean verify(Secret password, PasswordCredential credential)
      throws InterruptedException {
    PasswordHashParams p = credential.params();
    return (p != null && p.algorithm().equals("argon2id"))
        ? argon.verify(password, credential)
        : pb.verify(password, credential);
  }

  @Override
  public boolean needsRehash(PasswordCredential credential) {
    PasswordHashParams p = credential.params();
    if (p != null && p.algorithm().equals("argon2id")) {
      return reverse || (writeArgon && argon.needsRehash(credential));
    }
    return (p == null || p.algorithm().equals(Passwords.PBKDF2_SHA256))
        && (writeArgon || pb.needsRehash(credential));
  }
}
