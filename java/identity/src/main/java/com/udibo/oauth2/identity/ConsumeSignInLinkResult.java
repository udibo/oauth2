package com.udibo.oauth2.identity;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The answer of {@link IdentityService#consumeSignInLink}. No session is created: do that in the
 * application on {@code Success}.
 */
public sealed interface ConsumeSignInLinkResult {
  /**
   * The wire form, as TypeScript's {@code status}.
   *
   * @return the status, such as {@code success}
   */
  String status();

  /**
   * The link was redeemed.
   *
   * @param userId the user to sign in
   * @param email the address the link was sent to, or {@code null} for a link minted without one
   */
  record Success(String userId, @Nullable String email) implements ConsumeSignInLinkResult {
    /**
     * Checks the fields.
     *
     * @param userId the user to sign in
     * @param email the address the link was sent to, or {@code null} for a link minted without one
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
  record Expired() implements ConsumeSignInLinkResult {
    @Override
    public String status() {
      return "expired";
    }
  }

  /** The link is unknown, spent, or no longer addressed to the account. */
  record Invalid() implements ConsumeSignInLinkResult {
    @Override
    public String status() {
      return "invalid";
    }
  }

  /** The link is live but was asked for in another browser; it stays unspent. */
  record OtherBrowser() implements ConsumeSignInLinkResult {
    @Override
    public String status() {
      return "other-browser";
    }
  }
}
