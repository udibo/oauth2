package com.udibo.oauth2.identity;

/**
 * The verifier did not check the password at all, as distinct from finding it wrong: a call budget
 * is spent, a concurrency limit is reached, a circuit breaker is open, or remote checking is off,
 * so the password never left the process.
 *
 * <p>Sign-in refuses the attempt exactly as a wrong password, does not count it toward the account
 * lockout, and reports reason {@code not_checked}. Never send the password and then throw this:
 * once another system has seen it, report its answer, and treat a timeout as a wrong password. Keep
 * the password out of the message.
 */
public class PasswordNotCheckedException extends Exception {
  private static final long serialVersionUID = 1L;

  /** The exception with the message "password not checked". */
  public PasswordNotCheckedException() {
    this("password not checked");
  }

  /**
   * The exception with a message.
   *
   * @param message why the password was not checked, without the password
   */
  public PasswordNotCheckedException(String message) {
    super(message);
  }
}
