package com.udibo.oauth2.identity;

import java.time.Instant;
import org.jspecify.annotations.Nullable;

/**
 * Where {@link DefaultAccountLockout} keeps failure counts and locks. Back it with storage every
 * instance shares, such as columns on the users table; the testing artifact's {@code
 * MemoryLockoutStore} holds one process's records for tests and local development. Check an
 * implementation with the testing artifact's {@code LockoutStoreContract}.
 *
 * <p>Every method that changes a record must be atomic for that account: concurrent sign-ins each
 * get their own count, and a lock or release never overwrites a count it did not read.
 */
public interface LockoutStore {
  /**
   * The account's record. A record whose lock has expired may still be answered; one the store has
   * dropped answers {@code null}.
   *
   * @param userId the account
   * @param now the current time
   * @return the record, or {@code null} when there is none
   * @throws Exception when the store fails
   */
  @Nullable LockoutRecord get(String userId, Instant now) throws Exception;

  /**
   * Counts one attempt atomically. An active lock is kept and the count goes on; once a lock has
   * expired the count starts again at one without the lock.
   *
   * @param userId the account
   * @param now the current time
   * @return the record after counting
   * @throws Exception when the store fails
   */
  LockoutRecord increment(String userId, Instant now) throws Exception;

  /**
   * Writes a record as given, replacing any record there.
   *
   * @param userId the account
   * @param record the record
   * @throws Exception when the store fails
   */
  void set(String userId, LockoutRecord record) throws Exception;

  /**
   * Locks the account while its stored count is still at least {@code failures}. An active lock
   * keeps its end, which is answered; an expired one is replaced. A record that was cleared, or
   * whose fresh count is below {@code failures}, is left alone.
   *
   * @param userId the account
   * @param failures the count the lock was computed from
   * @param lockedUntil when the new lock ends
   * @param now the current time
   * @return the end of the lock in force, or {@code null} when nothing was locked
   * @throws Exception when the store fails
   */
  @Nullable Instant lock(String userId, int failures, Instant lockedUntil, Instant now)
      throws Exception;

  /**
   * Takes back one counted attempt atomically. The record is dropped when no count is left; a lock
   * stays only while the remaining count still reaches {@code maxAttempts}. A record whose lock has
   * expired is left alone.
   *
   * @param userId the account
   * @param maxAttempts the policy's threshold
   * @param now the current time
   * @throws Exception when the store fails
   */
  void release(String userId, int maxAttempts, Instant now) throws Exception;

  /**
   * Drops the account's failures and lock.
   *
   * @param userId the account
   * @throws Exception when the store fails
   */
  void clear(String userId) throws Exception;
}
