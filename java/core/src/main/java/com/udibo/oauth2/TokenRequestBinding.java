package com.udibo.oauth2;

import org.jspecify.annotations.Nullable;

/**
 * What the token endpoint verified about a token request beyond its form body.
 *
 * @param confirmation the key of the request's valid DPoP proof (RFC 9449), or {@code null}; a
 *     grant that receives it binds the tokens it issues to that key
 */
public record TokenRequestBinding(@Nullable TokenConfirmation confirmation) {
  /** A request with no DPoP proof. */
  public static final TokenRequestBinding NONE = new TokenRequestBinding(null);

  /**
   * The extensions that bind a token to the request's DPoP key: none when the request carried no
   * proof.
   *
   * @return the extensions
   */
  public AccessTokenExtensions extensions() {
    return confirmation == null
        ? AccessTokenExtensions.NONE
        : new AccessTokenExtensions(null, confirmation);
  }
}
