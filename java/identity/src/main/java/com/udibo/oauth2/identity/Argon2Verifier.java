package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.jspecify.annotations.Nullable;

/**
 * The {@link LegacyPasswordVerifier} for Argon2 hashes in PHC form ({@code argon2id}, {@code
 * argon2i} and {@code argon2d}, version 16 or 19), on Bouncy Castle.
 *
 * <p>A hash is recognized only in strict PHC form ({@code m}, {@code t} and {@code p} once each, in
 * any order, as decimals without leading zeros; unpadded salt and hash) with a salt of 8 to 1024
 * bytes, a 16 to 64-byte hash, and memory, passes and lanes within the limits (256 MiB, 10 and 16
 * by default). Each check allocates its memory cost on the calling thread; at most 4 run at once by
 * default, and one past the limit throws {@link PasswordNotCheckedException}.
 */
public final class Argon2Verifier implements LegacyPasswordVerifier {
  private static final int MIN_SALT_BYTES = 8;

  private final String id;
  private final long maxMemoryKib;
  private final long maxIterations;
  private final long maxParallelism;
  private final VerifySlots slots;

  /** A verifier with the id {@code argon2} and the default limits. */
  public Argon2Verifier() {
    this(builder());
  }

  private Argon2Verifier(Builder builder) {
    this.id = builder.id;
    this.maxMemoryKib = builder.maxMemoryKib;
    this.maxIterations = builder.maxIterations;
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
      Argon2BytesGenerator generator = new Argon2BytesGenerator();
      generator.init(parsed.parameters);
      byte[] derived = new byte[parsed.expected.length];
      generator.generateBytes(key, derived);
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
    return "Argon2Verifier[id=" + id + ", maxConcurrent=" + slots.limit() + "]";
  }

  private static final class Parsed {
    final Argon2Parameters parameters;
    final byte[] expected;

    Parsed(Argon2Parameters parameters, byte[] expected) {
      this.parameters = parameters;
      this.expected = expected;
    }
  }

  private @Nullable Parsed parse(String phc) {
    if (phc.length() > Pbkdf2Verifier.MAX_ENCODED_LENGTH
        || !StrictPhc.matches(phc, List.of("m", "t", "p"))) {
      return null;
    }
    Optional<PhcHash> found = PhcHash.parse(phc);
    if (found.isEmpty()) {
      return null;
    }
    PhcHash parsed = found.get();
    int type =
        switch (parsed.id()) {
          case "argon2id" -> Argon2Parameters.ARGON2_id;
          case "argon2i" -> Argon2Parameters.ARGON2_i;
          case "argon2d" -> Argon2Parameters.ARGON2_d;
          default -> -1;
        };
    OptionalInt version = parsed.version();
    int argonVersion;
    if (version.isEmpty() || version.getAsInt() == 16) {
      argonVersion = Argon2Parameters.ARGON2_VERSION_10;
    } else if (version.getAsInt() == 19) {
      argonVersion = Argon2Parameters.ARGON2_VERSION_13;
    } else {
      return null;
    }
    if (type < 0 || parsed.params().size() != 3) {
      return null;
    }
    long memory = StrictPhc.decimal(parsed.params().get("m"));
    long iterations = StrictPhc.decimal(parsed.params().get("t"));
    long parallelism = StrictPhc.decimal(parsed.params().get("p"));
    if (memory > maxMemoryKib
        || iterations > maxIterations
        || parallelism > maxParallelism
        || iterations < 1
        || parallelism < 1
        || memory < 8 * parallelism) {
      return null;
    }
    Optional<byte[]> salt = parsed.salt();
    Optional<byte[]> expected = parsed.hash();
    if (salt.isEmpty() || expected.isEmpty()) {
      return null;
    }
    int saltLength = salt.get().length;
    int hashLength = expected.get().length;
    if (saltLength < MIN_SALT_BYTES
        || saltLength > Pbkdf2Verifier.MAX_SALT_BYTES
        || hashLength < Pbkdf2Verifier.MIN_HASH_BYTES
        || hashLength > Pbkdf2Verifier.MAX_HASH_BYTES) {
      return null;
    }
    Argon2Parameters parameters =
        new Argon2Parameters.Builder(type)
            .withVersion(argonVersion)
            .withMemoryAsKB((int) memory)
            .withIterations((int) iterations)
            .withParallelism((int) parallelism)
            .withSalt(salt.get())
            .build();
    return new Parsed(parameters, expected.get());
  }

  /** Configures an {@link Argon2Verifier}. */
  public static final class Builder {
    private String id = "argon2";
    private long maxMemoryKib = 262_144;
    private long maxIterations = 10;
    private long maxParallelism = 16;
    private int maxConcurrent = 4;

    private Builder() {}

    /**
     * Sets the id reported on the {@code password.upgraded} event (default {@code argon2}).
     *
     * @param id the id
     * @return this builder
     */
    public Builder id(String id) {
      this.id = Objects.requireNonNull(id, "id");
      return this;
    }

    /**
     * Sets the most memory one check may use, in KiB (default 262,144, 256 MiB).
     *
     * @param maxMemoryKib the limit
     * @return this builder
     */
    public Builder maxMemoryKib(long maxMemoryKib) {
      this.maxMemoryKib = maxMemoryKib;
      return this;
    }

    /**
     * Sets the most passes accepted (default 10).
     *
     * @param maxIterations the limit
     * @return this builder
     */
    public Builder maxIterations(long maxIterations) {
      this.maxIterations = maxIterations;
      return this;
    }

    /**
     * Sets the most lanes accepted (default 16).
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
    public Argon2Verifier build() {
      return new Argon2Verifier(this);
    }
  }
}
