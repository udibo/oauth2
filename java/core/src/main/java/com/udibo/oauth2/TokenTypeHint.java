package com.udibo.oauth2;

import java.util.Optional;

/**
 * The {@code token_type_hint} of a revocation or introspection request (RFC 7009 section 2.1, RFC
 * 7662 section 2.1).
 *
 * <p>A hint orders the server's lookup and never restricts it, so a hint the server does not
 * recognize is ignored: {@link #fromWire(String)} gives an empty result and the server looks the
 * token up as both kinds.
 */
public enum TokenTypeHint {
  /** {@code access_token}. */
  ACCESS_TOKEN("access_token"),
  /** {@code refresh_token}. */
  REFRESH_TOKEN("refresh_token");

  private final String value;

  TokenTypeHint(String value) {
    this.value = value;
  }

  /**
   * The hint as RFC 7009 spells it.
   *
   * @return the hint
   */
  public String value() {
    return value;
  }

  /**
   * Reads a hint, comparing exactly.
   *
   * @param value the hint as read from the wire
   * @return the hint, or empty when it is not one the library knows
   */
  public static Optional<TokenTypeHint> fromWire(String value) {
    for (TokenTypeHint hint : values()) {
      if (hint.value.equals(value)) {
        return Optional.of(hint);
      }
    }
    return Optional.empty();
  }

  /**
   * The wire value.
   *
   * @return the hint
   */
  @Override
  public String toString() {
    return value;
  }
}
