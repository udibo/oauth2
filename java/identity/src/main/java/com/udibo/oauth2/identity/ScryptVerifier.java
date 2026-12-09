package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import org.bouncycastle.crypto.generators.SCrypt;
import org.jspecify.annotations.Nullable;

/**
 * The {@link LegacyPasswordVerifier} for scrypt hashes in PHC form, {@code $scrypt$ln=<log2
 * N>,r=<block size>,p=<parallelism>$<salt>$<hash>}, on Bouncy Castle.
 *
 * <p>A hash is recognized only in strict PHC form with {@code ln} from 1 to 30, a 16 to 64-byte
 * hash, a salt of at most 1024 bytes, and memory ({@code 128 * r * (N + p + 1)} bytes) and
 * parallelism within the limits (256 MiB and 4 by default). Each check allocates its memory cost on
 * the calling thread; at most 4 run at once by default, and one past the limit throws {@link
 * PasswordNotCheckedException}.
 */
public final class ScryptVerifier implements LegacyPasswordVerifier {
  private final String id;
  private final long maxMemoryBytes;
  private final long maxParallelism;
  private final VerifySlots slots;

  /** A verifier with the id {@code scrypt} and the default limits. */
  public ScryptVerifier() {
    this(builder());
  }

  private ScryptVerifier(Builder builder) {
    this.id = builder.id;
    this.maxMemoryBytes = builder.maxMemoryBytes;
    this.maxParallelism = builder.maxParallelism;
    this.slots = new VerifySlots(builder.maxConcurrent);
  }

  /**
   * Starts a verifier at the defaults.
   *
   * @return a builder
   */
  public static Builder builder() {
    return new Builder();
  }

  VerifySlots slots() {
    return slots;
  }

  @Override
  public String id() {
    return id;
  }

  @Override
  public boolean canVerify(Secret phc) {
    return parse(phc.expose()) != null;
  }

  @Override
  public boolean verify(Secret password, Secret phc) throws PasswordNotCheckedException {
    Parsed parsed = parse(phc.expose());
    if (parsed == null) {
      return false;
    }
    slots.take(id);
    byte[] key = Passwords.utf8(password.expose());
    try {
      byte[] derived =
          SCrypt.generate(
              key,
              parsed.salt,
              parsed.cost,
              parsed.blockSize,
              parsed.parallelism,
              parsed.expected.length);
      return MessageDigest.isEqual(derived, parsed.expected);
    } catch (RuntimeException e) {
      return false;
    } finally {
      Arrays.fill(key, (byte) 0);
      slots.release();
    }
  }

  @Override
  public String toString() {
    return "ScryptVerifier[id=" + id + ", maxConcurrent=" + slots.limit() + "]";
  }

  private static final class Parsed {
    final int cost;
    final int blockSize;
    final int parallelism;
    final byte[] salt;
    final byte[] expected;

    Parsed(int cost, int blockSize, int parallelism, byte[] salt, byte[] expected) {
      this.cost = cost;
      this.blockSize = blockSize;
      this.parallelism = parallelism;
      this.salt = salt;
      this.expected = expected;
    }
  }

  private @Nullable Parsed parse(String phc) {
    if (phc.length() > Pbkdf2Verifier.MAX_ENCODED_LENGTH
        || !StrictPhc.matches(phc, List.of("ln", "r", "p"))) {
      return null;
    }
    Optional<PhcHash> found = PhcHash.parse(phc);
    if (found.isEmpty()) {
      return null;
    }
    PhcHash parsed = found.get();
    if (!parsed.id().equals("scrypt")
        || parsed.version().isPresent()
        || parsed.params().size() != 3) {
      return null;
    }
    long logN = StrictPhc.decimal(parsed.params().get("ln"));
    long blockSize = StrictPhc.decimal(parsed.params().get("r"));
    long parallelism = StrictPhc.decimal(parsed.params().get("p"));
    // Bouncy Castle takes N as an int, so ln stops at 30 (2^30 blocks is 128 GiB per unit of r).
    if (logN < 1
        || logN > 30
        || blockSize < 1
        || parallelism < 1
        || parallelism > maxParallelism
        || blockSize * parallelism >= 1L << 30) {
      return null;
    }
    // 128 * r * (2^ln + p + 1) bytes, refused once it passes the limit or overflows.
    long blocks = (1L << logN) + parallelism + 1;
    long memory;
    try {
      memory = Math.multiplyExact(Math.multiplyExact(128L, blockSize), blocks);
    } catch (ArithmeticException e) {
      return null;
    }
    if (memory > maxMemoryBytes) {
      return null;
    }
    Optional<byte[]> salt = parsed.salt();
    Optional<byte[]> expected = parsed.hash();
    if (salt.isEmpty() || expected.isEmpty()) {
      return null;
    }
    int hashLength = expected.get().length;
    if (salt.get().length > Pbkdf2Verifier.MAX_SALT_BYTES
        || hashLength < Pbkdf2Verifier.MIN_HASH_BYTES
        || hashLength > Pbkdf2Verifier.MAX_HASH_BYTES) {
      return null;
    }
    return new Parsed(1 << logN, (int) blockSize, (int) parallelism, salt.get(), expected.get());
  }

  /** Configures a {@link ScryptVerifier}. */
  public static final class Builder {
    private String id = "scrypt";
    private long maxMemoryBytes = 256L * 1024 * 1024;
    private long maxParallelism = 4;
    private int maxConcurrent = 4;

    private Builder() {}

    /**
     * Sets the id reported on the {@code password.upgraded} event (default {@code scrypt}).
     *
     * @param id the id
     * @return this builder
     */
    public Builder id(String id) {
      this.id = Objects.requireNonNull(id, "id");
      return this;
    }

    /**
     * Sets the most memory one check may use, in bytes (default 256 MiB).
     *
     * @param maxMemoryBytes the limit
     * @return this builder
     */
    public Builder maxMemoryBytes(long maxMemoryBytes) {
      this.maxMemoryBytes = maxMemoryBytes;
      return this;
    }

    /**
     * Sets the most parallelism accepted (default 4).
     *
     * @param maxParallelism the limit
     * @return this builder
     */
    public Builder maxParallelism(long maxParallelism) {
      this.maxParallelism = maxParallelism;
      return this;
    }

    /**
     * Sets how many checks may run at once (default 4). A check past the limit is not run and
     * throws {@link PasswordNotCheckedException}.
     *
     * @param maxConcurrent the limit, at least 1
     * @return this builder
     */
    public Builder maxConcurrent(int maxConcurrent) {
      if (maxConcurrent < 1) {
        throw new IllegalArgumentException("the concurrency limit must be at least 1");
      }
      this.maxConcurrent = maxConcurrent;
      return this;
    }

    /**
     * Builds the verifier.
     *
     * @return the verifier
     */
    public ScryptVerifier build() {
      return new ScryptVerifier(this);
    }
  }
}
