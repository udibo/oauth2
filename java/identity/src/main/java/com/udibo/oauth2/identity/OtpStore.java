package com.udibo.oauth2.identity;

import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * App-owned storage for {@link EmailOtpService}. "Active" means neither consumed nor invalidated;
 * expiry stays the service's concern so it can report {@code expired} on its own. Back it with your
 * database in production; {@code MemoryOtpStore} in the testing artifact serves tests and local
 * development.
 */
public interface OtpStore {
  /**
   * Persists a new active record.
   *
   * @param record the record
   * @throws Exception when the store fails
   */
  void create(OtpRecord record) throws Exception;

  /**
   * The active record with the latest {@code createdAt} for {@code (email, purpose)}, ordered by
   * {@code createdAt} and never by insertion, since {@link #consume(String, String)} retires records
   * by the same field. Must still return an expired record: the service reports expiry itself.
   *
   * @param email the case-folded address
   * @param purpose the purpose
   * @return the record, or empty when the pair has no active code
   * @throws Exception when the store fails
   */
  Optional<OtpRecord> findActive(String email, String purpose) throws Exception;

  /**
   * Increments a record's attempt count and answers the new count, or 0 for an unknown id. Must be
   * one atomic operation (such as {@code UPDATE ... SET attempts = attempts + 1 RETURNING
   * attempts}): the service spends the guess budget by the count returned, so a read-then-write
   * lets concurrent guesses get past {@code maxAttempts}.
   *
   * @param id the record id
   * @return the count after the increment, or 0
   * @throws Exception when the store fails
   */
  int recordAttempt(String id) throws Exception;

  /**
   * Consumes an active code atomically. Answers {@code true} only to the caller that took it out of
   * the active set; concurrent or repeated claims answer {@code false}.
   *
   * <p>A successful claim also deactivates, in the same atomic operation, every other active record
   * for the same {@code (email, purpose)} created no later than the claimed one, so signing in with
   * the newest code leaves no older code redeemable. Records created after it, other pairs and,
   * when the claim fails, every record stay active. A store that keeps one active code per pair
   * already does this.
   *
   * @param id the record id
   * @return whether this caller claimed the code
   * @throws Exception when the store fails
   */
  default boolean consume(String id) throws Exception {
    return consume(id, null);
  }

  /**
   * Consumes an active code only when its immutable subject equals {@code subject}.
   *
   * @param id the record id
   * @param subject the expected account id, or null for a purpose-generic code
   * @return whether this caller claimed the code
   * @throws Exception when the store fails
   */
  boolean consume(String id, @Nullable String subject) throws Exception;

  /**
   * Deactivates the one record with this id, for a code whose send failed. Unlike {@link
   * #consume(String, String)} it deactivates no other record, and unlike {@link #invalidate} a
   * concurrent request's code survives. A no-op for an unknown id.
   *
   * @param id the record id
   * @throws Exception when the store fails
   */
  void invalidateById(String id) throws Exception;

  /**
   * Deactivates every active record for {@code (email, purpose)}.
   *
   * @param email the case-folded address
   * @param purpose the purpose
   * @throws Exception when the store fails
   */
  void invalidate(String email, String purpose) throws Exception;
}
