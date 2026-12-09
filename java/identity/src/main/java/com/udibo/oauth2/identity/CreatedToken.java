package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.time.Instant;
import java.util.Objects;

/**
 * A freshly minted single-use token.
 *
 * @param token the raw token to deliver; only its hash is stored
 * @param expiresAt when it expires
 */
public record CreatedToken(Secret token, Instant expiresAt) {
  /**
   * Checks the fields.
   *
   * @param token the raw token
   * @param expiresAt when it expires
   */
  public CreatedToken {
    Objects.requireNonNull(token, "token");
    Objects.requireNonNull(expiresAt, "expiresAt");
  }
}
