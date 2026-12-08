package com.udibo.oauth2;

import org.jspecify.annotations.Nullable;

/**
 * The short-lived map from an authorization request's {@code state} to its {@link
 * AuthRequestRecord}.
 *
 * <p>The load-bearing method is {@link #take(String)}: a client claims the record with it before
 * calling the token endpoint, so of two callbacks racing on one {@code state} only one reaches it.
 * A store shared between processes implements it with the backing store's own atomic primitive
 * ({@code GETDEL}, {@code DELETE ... RETURNING}). Check an implementation with {@code
 * AuthRequestStorageContract} from {@code udibo-oauth2-testing}.
 *
 * <p>Methods may throw any exception; the library treats it as the storage being unavailable and
 * never inspects its cause. {@link InterruptedException} is cancellation.
 */
public interface AuthRequestStorage {
  /**
   * The record for {@code state}, or {@code null} when there is none. An implementation may also
   * return {@code null} for, and remove, a record past {@link AuthRequestRecord#expiresAt()}.
   *
   * @param state the request's {@code state}
   * @return the record, or {@code null}
   * @throws Exception when the storage fails
   */
  @Nullable AuthRequestRecord get(String state) throws Exception;

  /**
   * Stores {@code record} under {@code state}, replacing any record there.
   *
   * @param state the request's {@code state}
   * @param record the record
   * @throws Exception when the storage fails
   */
  void set(String state, AuthRequestRecord record) throws Exception;

  /**
   * Returns the record for {@code state} and removes it in one atomic step, or {@code null} when
   * there is none.
   *
   * @param state the request's {@code state}
   * @return the record, or {@code null}
   * @throws Exception when the storage fails
   */
  @Nullable AuthRequestRecord take(String state) throws Exception;

  /**
   * Removes the record for {@code state}, if any.
   *
   * @param state the request's {@code state}
   * @throws Exception when the storage fails
   */
  void delete(String state) throws Exception;

  /**
   * Removes records when the client clears its session. A store private to one browser or session
   * removes every record. A store shared between users removes only expired records, so one user's
   * sign-out does not cancel another user's sign-in still in progress.
   *
   * @throws Exception when the storage fails
   */
  void clear() throws Exception;
}
