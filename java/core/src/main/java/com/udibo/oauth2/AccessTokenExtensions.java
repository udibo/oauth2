package com.udibo.oauth2;

import org.jspecify.annotations.Nullable;

/**
 * Protocol claims beyond the RFC 9068 set that a grant passes to {@link
 * TokenGenerator#generateAccessToken}. A signed-token generator must emit each one present: {@code
 * actor} as the {@code act} claim and {@code confirmation} as the {@code cnf} claim.
 *
 * @param actor the RFC 8693 {@code act} claim of a token issued by token exchange, or {@code null}
 * @param confirmation the RFC 9449 key binding of a DPoP-bound token, or {@code null}
 */
public record AccessTokenExtensions(
    @Nullable ActorClaim actor, @Nullable TokenConfirmation confirmation) {
  /** No extensions. */
  public static final AccessTokenExtensions NONE = new AccessTokenExtensions(null, null);
}
