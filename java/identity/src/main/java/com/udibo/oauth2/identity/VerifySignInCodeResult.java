package com.udibo.oauth2.identity;

import java.util.Objects;

/**
 * The answer of {@link IdentityService#verifySignInCode}: only success or invalid, so the answer
 * never reveals whether an account exists. The precise reason is on the {@code signin_code.failed}
 * event.
 */
public sealed interface VerifySignInCodeResult {
  /**
   * The wire form, as TypeScript's {@code status}.
   *
   * @return the status, such as {@code success}
   */
  String status();

  /**
   * The code was accepted.
   *
   * @param userId the user to sign in
   */
  record Success(String userId) implements VerifySignInCodeResult {
    /**
     * Checks the fields.
     *
     * @param userId the user to sign in
     */
    public Success {
      Objects.requireNonNull(userId, "userId");
    }

    @Override
    public String status() {
      return "success";
    }
  }

  /** The code was refused. */
  record Invalid() implements VerifySignInCodeResult {
    @Override
    public String status() {
      return "invalid";
    }
  }
}
