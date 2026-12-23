package com.udibo.oauth2.identity;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The answer of {@link IdentityService#verifyEmail}. {@code Expired} and {@code Invalid} are told
 * apart so the UI can offer to resend; {@code SignInRequired} and {@code WrongAccount} leave a live
 * link unspent for the right account to retry.
 */
public sealed interface VerifyEmailResult {
  /**
   * The wire form, as TypeScript's {@code status}.
   *
   * @return the status, such as {@code success}
   */
  String status();

  /**
   * The address was verified.
   *
   * @param userId the account
   * @param email the address the link was issued for, or {@code null}
   */
  record Success(String userId, @Nullable String email) implements VerifyEmailResult {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param email the address the link was issued for, or {@code null}
     */
    public Success {
      Objects.requireNonNull(userId, "userId");
    }

    @Override
    public String status() {
      return "success";
    }
  }

  /** The link expired. */
  record Expired() implements VerifyEmailResult {
    @Override
    public String status() {
      return "expired";
    }
  }

  /** The link is unknown or spent. */
  record Invalid() implements VerifyEmailResult {
    @Override
    public String status() {
      return "invalid";
    }
  }

  /** A live link presented without a session. */
  record SignInRequired() implements VerifyEmailResult {
    @Override
    public String status() {
      return "sign-in-required";
    }
  }

  /** A live link presented with another account's session. */
  record WrongAccount() implements VerifyEmailResult {
    @Override
    public String status() {
      return "wrong-account";
    }
  }
}
