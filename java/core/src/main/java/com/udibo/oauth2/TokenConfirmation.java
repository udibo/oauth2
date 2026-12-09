package com.udibo.oauth2;

/**
 * A token's {@code cnf} claim (RFC 7800): the key it is bound to.
 *
 * @param jkt the JWK SHA-256 thumbprint of the DPoP key (RFC 9449 section 6.1)
 */
public record TokenConfirmation(String jkt) {
  /**
   * Checks the thumbprint.
   *
   * @throws IllegalArgumentException when {@code jkt} is empty
   */
  public TokenConfirmation {
    if (jkt.isEmpty()) {
      throw new IllegalArgumentException("a confirmation needs a thumbprint");
    }
  }
}
