package com.udibo.oauth2.identity;

/**
 * The lockout policy the identity service takes. {@link DefaultAccountLockout} is the shipped
 * consecutive-failure policy; implement this for another (backoff, per-network lockout, a lockout
 * admin tooling owns). To share the built-in policy across instances, implement {@link
 * LockoutStore} instead.
 */
public interface AccountLockout {
  /**
   * The account's current state. An expired lock reads as unlocked.
   *
   * @param userId the account
   * @return the state
   * @throws Exception when the store fails
   */
  LockoutStatus status(String userId) throws Exception;

  /**
   * Counts one sign-in attempt atomically, before its password is checked. {@code justLocked} is
   * true for exactly one attempt per lock. The service checks the password only when the result is
   * unlocked or {@code justLocked}.
   *
   * @param userId the account
   * @return the count and lock after this attempt
   * @throws Exception when the store fails
   */
  LockoutAttempt reserveAttempt(String userId) throws Exception;

  /**
   * Takes back one attempt whose password was never checked, undoing any lock its count created
   * unless the remaining attempts reach the threshold on their own.
   *
   * @param userId the account
   * @return whether the attempt is no longer counted
   * @throws Exception when the store fails
   */
  boolean releaseAttempt(String userId) throws Exception;

  /**
   * Clears the account's failures and lock, after a successful sign-in or an unlock.
   *
   * @param userId the account
   * @throws Exception when the store fails
   */
  void reset(String userId) throws Exception;
}
