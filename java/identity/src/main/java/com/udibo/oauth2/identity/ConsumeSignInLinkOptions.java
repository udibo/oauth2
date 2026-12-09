package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import org.jspecify.annotations.Nullable;

/**
 * Options for {@link IdentityService#consumeSignInLink}.
 *
 * @param nonce the sign-in link nonce the opening browser holds (from {@link
 *     SignInLinkBinding#create}, typically read from its cookie), or {@code null}; a link requested
 *     with a binding redeems only when this nonce hashes to it
 * @param requireBinding whether to refuse a link minted without a binding as well as a mismatched
 *     one; set it once every link the application sends is bound
 */
public record ConsumeSignInLinkOptions(@Nullable Secret nonce, boolean requireBinding) {
  /** No nonce, and unbound links allowed. */
  public static final ConsumeSignInLinkOptions NONE = new ConsumeSignInLinkOptions(null, false);
}
