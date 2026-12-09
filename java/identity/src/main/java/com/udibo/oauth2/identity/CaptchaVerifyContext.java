package com.udibo.oauth2.identity;

import org.jspecify.annotations.Nullable;

/**
 * What a {@link CaptchaProvider} may check a token against.
 *
 * @param ip the client's address, or {@code null}
 * @param action the action the token was minted for, or {@code null}
 */
public record CaptchaVerifyContext(@Nullable String ip, @Nullable String action) {
  /** No context. */
  public static final CaptchaVerifyContext EMPTY = new CaptchaVerifyContext(null, null);
}
