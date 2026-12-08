package com.udibo.oauth2;

import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * An OAuth grant type: one of the six {@link Standard} grant types the library names, or an {@link
 * Extension} grant type (RFC 6749 sections 4.5 and A.10, rule 11 of the repository's {@code
 * PORTING.md}).
 *
 * <p>A grant type is a non-empty string of visible ASCII ({@code 0x21} to {@code 0x7E}) and
 * compares by exact string, with no trimming, case folding or normalization. {@link #parse(String)}
 * always gives a known value its {@link Standard} constant, so an "is this grant allowed" check
 * cannot be bypassed by spelling; {@code Authorization_Code} is an extension, not the authorization
 * code grant.
 *
 * {@snippet :
 * boolean exchange =
 *     switch (GrantType.parse(wireValue)) {
 *       case GrantType.Standard.TOKEN_EXCHANGE -> true;
 *       case GrantType.Standard standard -> false;
 *       case GrantType.Extension extension -> false;
 *     };
 * }
 */
public sealed interface GrantType permits GrantType.Standard, GrantType.Extension {
  /**
   * The grant type as it appears on the wire.
   *
   * @return the grant type
   */
  String value();

  /**
   * Parses a grant type: a known value gives its {@link Standard} constant, any other valid value
   * an {@link Extension}.
   *
   * @param value the grant type as read from the wire
   * @return the grant type
   * @throws IllegalArgumentException when the value is empty or has a character outside visible
   *     ASCII
   */
  static GrantType parse(String value) {
    Standard standard = Standard.BY_VALUE.get(value);
    return standard != null ? standard : new Extension(value);
  }

  /**
   * Whether {@code value} is valid grant type syntax: non-empty visible ASCII.
   *
   * @param value the text to check
   * @return whether it is valid
   */
  static boolean isValid(String value) {
    if (value.isEmpty()) {
      return false;
    }
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (c < 0x21 || c > 0x7E) {
        return false;
      }
    }
    return true;
  }

  /** The grant types the library names. */
  enum Standard implements GrantType {
    /** {@code authorization_code}, RFC 6749 section 4.1. */
    AUTHORIZATION_CODE("authorization_code"),
    /** {@code urn:ietf:params:oauth:grant-type:device_code}, RFC 8628. */
    DEVICE_CODE("urn:ietf:params:oauth:grant-type:device_code"),
    /** {@code refresh_token}, RFC 6749 section 6. */
    REFRESH_TOKEN("refresh_token"),
    /** {@code client_credentials}, RFC 6749 section 4.4. */
    CLIENT_CREDENTIALS("client_credentials"),
    /** {@code password}, RFC 6749 section 4.3. */
    PASSWORD("password"),
    /** {@code urn:ietf:params:oauth:grant-type:token-exchange}, RFC 8693. */
    TOKEN_EXCHANGE("urn:ietf:params:oauth:grant-type:token-exchange");

    private static final Map<String, Standard> BY_VALUE =
        Arrays.stream(values())
            .collect(Collectors.toUnmodifiableMap(s -> s.value, Function.identity()));

    private final String value;

    Standard(String value) {
      this.value = value;
    }

    @Override
    public String value() {
      return value;
    }

    /**
     * The wire value.
     *
     * @return the grant type
     */
    @Override
    public String toString() {
      return value;
    }
  }

  /**
   * An extension grant type, kept exactly as spelled.
   *
   * @param value the grant type
   */
  record Extension(String value) implements GrantType {
    /**
     * Checks the value.
     *
     * @throws IllegalArgumentException when the value is not valid syntax, or is a {@link Standard}
     *     grant type, which {@link GrantType#parse(String)} gives its constant
     */
    public Extension {
      Objects.requireNonNull(value, "value");
      if (!GrantType.isValid(value)) {
        throw new IllegalArgumentException("a grant type must be non-empty visible ASCII");
      }
      if (Standard.BY_VALUE.containsKey(value)) {
        throw new IllegalArgumentException(
            value + " is a standard grant type; use GrantType.parse or GrantType.Standard");
      }
    }

    /**
     * The wire value.
     *
     * @return the grant type
     */
    @Override
    public String toString() {
      return value;
    }
  }
}
