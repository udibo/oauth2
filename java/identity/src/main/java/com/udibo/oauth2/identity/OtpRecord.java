package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.time.Instant;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A stored one-time code. It holds the code's hash, never the code, so a leaked record cannot be
 * replayed.
 *
 * @param id opaque unique id, the store's key for attempt and consume updates
 * @param email the address the code was issued to, case-folded by the service
 * @param purpose what the code authorizes, such as {@code signin}
 * @param codeHash the code's hash; opaque to the store, the service computes it
 * @param expiresAt when the code expires
 * @param attempts verification attempts recorded so far, every checked attempt included
 * @param maxAttempts the attempt budget; a wrong code on the attempt that reaches it ends the code
 * @param createdAt when the code was created
 * @param subject immutable account id the code was issued for, when account-bound
 */
public record OtpRecord(
    String id,
    String email,
    String purpose,
    Secret codeHash,
    Instant expiresAt,
    int attempts,
    int maxAttempts,
    Instant createdAt,
    @Nullable String subject) {
  /**
   * Creates a purpose-generic record with no account subject.
   *
   * @param id opaque unique id
   * @param email the address, case-folded
   * @param purpose what the code authorizes
   * @param codeHash the code's hash
   * @param expiresAt when the code expires
   * @param attempts attempts recorded so far
   * @param maxAttempts the attempt budget
   * @param createdAt when the code was created
   */
  public OtpRecord(
      String id,
      String email,
      String purpose,
      Secret codeHash,
      Instant expiresAt,
      int attempts,
      int maxAttempts,
      Instant createdAt) {
    this(id, email, purpose, codeHash, expiresAt, attempts, maxAttempts, createdAt, null);
  }

  /**
   * Checks the fields.
   *
   * @param id opaque unique id
   * @param email the address, case-folded
   * @param purpose what the code authorizes
   * @param codeHash the code's hash
   * @param expiresAt when the code expires
   * @param attempts attempts recorded so far; not negative
   * @param maxAttempts the attempt budget; at least 1
   * @param createdAt when the code was created
   * @param subject immutable account id, or null for a purpose-generic code
   */
  public OtpRecord {
    Objects.requireNonNull(id, "id");
    Objects.requireNonNull(email, "email");
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(codeHash, "codeHash");
    Objects.requireNonNull(expiresAt, "expiresAt");
    Objects.requireNonNull(createdAt, "createdAt");
    if (attempts < 0) {
      throw new IllegalArgumentException("attempts must not be negative, got " + attempts);
    }
    if (maxAttempts < 1) {
      throw new IllegalArgumentException("maxAttempts must be at least 1, got " + maxAttempts);
    }
  }

  /**
   * This record with another attempt count.
   *
   * @param attempts the new count
   * @return the copy
   */
  public OtpRecord withAttempts(int attempts) {
    return new OtpRecord(
        id, email, purpose, codeHash, expiresAt, attempts, maxAttempts, createdAt, subject);
  }
}
