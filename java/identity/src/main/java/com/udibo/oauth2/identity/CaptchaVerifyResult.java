package com.udibo.oauth2.identity;

import org.jspecify.annotations.Nullable;

/**
 * A {@link CaptchaProvider}'s verdict on a token.
 *
 * @param success whether the token passed
 * @param score the provider's score, for providers that give one, or {@code null}
 */
public record CaptchaVerifyResult(boolean success, @Nullable Double score) {}
