package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import org.jspecify.annotations.Nullable;

/** Read both native formats with an explicit migration policy. */
public final class MixedPasswordHasher implements PasswordHasher {
  @FunctionalInterface
  interface Derivation {
    Secret derive(Secret password, String salt, int cost) throws InterruptedException;
  }

  private final Derivation argon;
  private final Derivation pbkdf2;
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
    this(writeArgon, reverse, pb, Passwords::hashPassword, new Argon2idPasswordHasher()::derive);
  }

  MixedPasswordHasher(
      boolean writeArgon,
      boolean reverse,
      PasswordIdentityService pb,
      Derivation pbkdf2,
      Derivation argon) {
    if (pb.iterations() > 10_000_000)
      throw new IllegalArgumentException("Mixed PBKDF2 budget exceeds 10,000,000 iterations");
    this.pbkdf2 = pbkdf2;
    this.argon = argon;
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

  private record Work(PasswordCredential credential, boolean matched) {}

  // Unknown-account hashing and real verification use the same sequence.
  private Work work(Secret password, @Nullable PasswordCredential row) throws InterruptedException {
    var p = row == null ? null : row.params();
    var fresh = Passwords.generateSalt();
    int budget = pb.iterations();
    int cost = p == null ? Passwords.LEGACY_PBKDF2_ITERATIONS : p.iterations();
    boolean usePb =
        row != null
            && (p == null
                || (p.algorithm().equals(Passwords.PBKDF2_SHA256) && p.settings() == null))
            && cost > 0
            && cost <= budget;
    int n = usePb ? cost : budget;
    var expected = row == null ? Secret.of("0".repeat(64)) : row.hash();
    var digest = pbkdf2.derive(password, row != null && usePb ? row.salt().expose() : fresh, n);
    pbkdf2.derive(password, fresh, budget - n + 1);
    boolean matched = Secret.same(expected, digest) && usePb;
    var params = new PasswordHashParams(Passwords.PBKDF2_SHA256, budget);
    boolean useArgon =
        row != null
            && p != null
            && p.algorithm().equals("argon2id")
            && p.iterations() == 2
            && row.salt().expose().matches("[0-9a-f]{32}")
            && expected.expose().matches("[0-9a-f]{64}");
    for (int memory : new int[] {19456, 32768, 65536}) {
      var value =
          argon.derive(password, row != null && useArgon ? row.salt().expose() : fresh, memory);
      var settings = "v=19,m=" + memory + ",p=1";
      if (Secret.same(expected, value) && useArgon && p != null && settings.equals(p.settings()))
        matched = true;
      if (writeArgon && memory == 32768) {
        digest = value;
        params = new PasswordHashParams("argon2id", 2, settings);
      }
    }
    return new Work(new PasswordCredential(digest, Secret.of(fresh), params), matched);
  }

  @Override
  public PasswordCredential hash(Secret password) throws InterruptedException {
    return work(password, null).credential();
  }

  @Override
  public boolean verify(Secret password, PasswordCredential credential)
      throws InterruptedException {
    return work(password, credential).matched();
  }

  @Override
  public boolean needsRehash(PasswordCredential credential) {
    PasswordHashParams p = credential.params();
    if (p != null && p.algorithm().equals("argon2id")) {
      return reverse || (writeArgon && "v=19,m=19456,p=1".equals(p.settings()));
    }
    return (p == null || p.algorithm().equals(Passwords.PBKDF2_SHA256))
        && (writeArgon || pb.needsRehash(credential));
  }
}
