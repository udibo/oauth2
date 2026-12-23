package com.udibo.oauth2.identity;

import java.time.Instant;
import java.util.Optional;

/**
 * App-owned storage for {@link TokenFlowService}, keyed by token hash. Back it with your database;
 * {@code MemoryTokenFlowStore} in the testing artifact serves tests and local development.
 */
public interface TokenFlowStore {
  /**
   * Persists a new pending record.
   *
   * @param record the record
   * @throws Exception when the store fails
   */
  void save(TokenFlowRecord record) throws Exception;

  /**
   * The record for a token hash, expired or consumed included: the service reports those apart from
   * an unknown token.
   *
   * @param tokenHash the hash
   * @return the record, or empty
   * @throws Exception when the store fails
   */
  Optional<TokenFlowRecord> get(String tokenHash) throws Exception;

  /**
   * Stamps a pending record consumed, atomically: answers {@code true} only to the caller that
   * stamped it, and never overwrites an earlier stamp. Use a conditional update ({@code WHERE
   * consumed_at IS NULL}).
   *
   * @param tokenHash the hash
   * @param consumedAt the stamp
   * @return whether this call claimed the token
   * @throws Exception when the store fails
   */
  boolean markConsumed(String tokenHash, Instant consumedAt) throws Exception;

  /**
   * Deletes the pending (unconsumed) records for {@code (purpose, subject)}. Consumed records stay,
   * so a replayed link still reads as consumed.
   *
   * @param purpose the purpose
   * @param subject the subject
   * @throws Exception when the store fails
   */
  void deleteBySubject(String purpose, String subject) throws Exception;

  /**
   * Deletes the pair's pending records and saves {@code record}, in one atomic step, so concurrent
   * replacements leave exactly one pending token. Consumed records, other subjects and other
   * purposes stay.
   *
   * @param record the new record
   * @throws Exception when the store fails
   */
  void replacePending(TokenFlowRecord record) throws Exception;
}
