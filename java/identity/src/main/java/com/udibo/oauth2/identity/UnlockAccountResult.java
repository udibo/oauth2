package com.udibo.oauth2.identity;

import java.util.Objects;

/** The answer of {@link IdentityService#unlockAccount}. */
public sealed interface UnlockAccountResult {
  /**
   * The wire form, as TypeScript's {@code status}.
   *
   * @return the status, such as {@code success}
   */
  String status();

  /**
   * The lockout was cleared.
   *
   * @param userId the account
   */
  record Success(String userId) implements UnlockAccountResult {
    /**
     * Checks the fields.
     *
     * @param userId the account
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
  record Expired() implements UnlockAccountResult {
    @Override
    public String status() {
      return "expired";
    }
  }

  /** The link is unknown, spent, or no longer addressed to the account. */
  record Invalid() implements UnlockAccountResult {
    @Override
    public String status() {
      return "invalid";
    }
  }
}
