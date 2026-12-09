package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.util.Arrays;
import java.util.Objects;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;

/**
 * The {@link LegacyPasswordVerifier} for bcrypt hashes ({@code $2a$}, {@code $2b$} and {@code
 * $2y$}), on Bouncy Castle.
 *
 * <p>A hash is recognized only in the 60-character modular-crypt form with a two-digit cost from 4
 * up to the maximum (15 by default). {@code $2x$}, the format of the broken 2011 implementation, is
 * declined, which reads as a wrong password. As every bcrypt implementation does, only the first 72
 * bytes of the password count. One check at cost 15 takes about a second of CPU on the calling
 * thread; at most 4 run at once by default, and one past the limit throws {@link
 * PasswordNotCheckedException}.
 */
public final class BcryptVerifier implements LegacyPasswordVerifier {
  private static final String ALPHABET =
      "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

  private final String id;
  private final int maxCost;
  private final VerifySlots slots;

  /** A verifier with the id {@code bcrypt}, a maximum cost of 15 and 4 concurrent checks. */
  public BcryptVerifier() {
    this(builder());
  }

  private BcryptVerifier(Builder builder) {
    this.id = builder.id;
    this.maxCost = builder.maxCost;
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
    return recognizes(phc.expose());
  }

  @Override
  public boolean verify(Secret password, Secret phc) throws PasswordNotCheckedException {
    String hash = phc.expose();
    if (!recognizes(hash) || !saltIsCanonical(hash)) {
      return false;
    }
    slots.take(id);
    byte[] bytes = Passwords.utf8(password.expose());
    byte[] key = Arrays.copyOf(bytes, Math.min(bytes.length, 72));
    try {
      return OpenBSDBCrypt.checkPassword(hash, key);
    } catch (RuntimeException e) {
      return false;
    } finally {
      Arrays.fill(bytes, (byte) 0);
      Arrays.fill(key, (byte) 0);
      slots.release();
    }
  }

  @Override
  public String toString() {
    return "BcryptVerifier[id="
        + id
        + ", maxCost="
        + maxCost
        + ", maxConcurrent="
        + slots.limit()
        + "]";
  }

  private boolean recognizes(String phc) {
    if (phc.length() != 60
        || phc.charAt(0) != '$'
        || phc.charAt(1) != '2'
        || "aby".indexOf(phc.charAt(2)) < 0
        || phc.charAt(3) != '$'
        || phc.charAt(6) != '$') {
      return false;
    }
    char tens = phc.charAt(4);
    char units = phc.charAt(5);
    if (tens < '0' || tens > '9' || units < '0' || units > '9') {
      return false;
    }
    for (int i = 7; i < 60; i++) {
      if (ALPHABET.indexOf(phc.charAt(i)) < 0) {
        return false;
      }
    }
    int cost = (tens - '0') * 10 + (units - '0');
    return cost >= 4 && cost <= maxCost;
  }

  /** The 22-character salt encodes 16 bytes; the last character's 4 spare bits must be zero. */
  private static boolean saltIsCanonical(String phc) {
    return (ALPHABET.indexOf(phc.charAt(7 + 21)) & 0x0f) == 0;
  }

  /** Configures a {@link BcryptVerifier}. */
  public static final class Builder {
    private String id = "bcrypt";
    private int maxCost = 15;
    private int maxConcurrent = 4;

    private Builder() {}

    /**
     * Sets the id reported on the {@code password.upgraded} event (default {@code bcrypt}).
     *
     * @param id the id
     * @return this builder
     */
    public Builder id(String id) {
      this.id = Objects.requireNonNull(id, "id");
      return this;
    }

    /**
     * Sets the highest cost accepted, from 4 to 31 (default 15). Each step doubles the work of one
     * sign-in attempt.
     *
     * @param maxCost the highest cost
     * @return this builder
     */
    public Builder maxCost(int maxCost) {
      if (maxCost < 4 || maxCost > 31) {
        throw new IllegalArgumentException("bcrypt max cost must be from 4 to 31");
      }
      this.maxCost = maxCost;
      return this;
    }

    /**
     * Sets how many checks may run at once (default 4). A check past the limit is not run and
     * throws {@link PasswordNotCheckedException}, which sign-in reports as {@code not_checked}.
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
    public BcryptVerifier build() {
      return new BcryptVerifier(this);
    }
  }
}
