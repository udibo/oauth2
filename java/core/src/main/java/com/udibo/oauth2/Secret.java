package com.udibo.oauth2;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A string that must not leak: an access or refresh token, an authorization, device or one-time
 * code, a client secret, a PKCE verifier, a session id or a private key (rule 14 of the
 * repository's {@code PORTING.md}).
 *
 * <p>{@link #toString()} and string concatenation give {@value #PLACEHOLDER}. Read the value with
 * {@link #expose()}, only where the protocol needs it: a response body, a request the library
 * sends, or a store it hands the model to. A store must call {@code expose()} when it persists a
 * secret and wrap the stored value again with {@link #of(String)} when it reads one back.
 *
 * <p>Compare with {@link #matches(Secret)}, which runs in constant time for a given length. A
 * secret offers no other equality: {@link Object#equals(Object)} and {@link Object#hashCode()} are
 * identity, so a secret is never a map key by value. The class is not {@link java.io.Serializable},
 * so Java serialization fails, and its package is not open, so reflection from another module
 * cannot read the field.
 *
 * <p>The placeholder text is never a valid secret: {@link #of(String)} refuses it, so a row that
 * was saved without {@code expose()} fails when it is read back. An empty string is allowed; {@link
 * #isEmpty()} reports it, and each credential check refuses it there.
 *
 * {@snippet :
 * Secret token = Secret.of("2YotnFZFEjr1zCsicMWpAA");
 * String printed = "token=" + token; // "token=[REDACTED]"
 * String value = token.expose(); // "2YotnFZFEjr1zCsicMWpAA"
 * }
 */
public final class Secret {
  /** What a secret prints as. */
  public static final String PLACEHOLDER = "[REDACTED]";

  private final String value;

  private Secret(String value) {
    this.value = value;
  }

  /**
   * Wraps a value.
   *
   * @param value the secret value
   * @return the secret
   * @throws IllegalArgumentException when {@code value} is the placeholder text
   */
  public static Secret of(String value) {
    Objects.requireNonNull(value, "value");
    if (isPlaceholder(value)) {
      throw new IllegalArgumentException(
          "a secret cannot be \""
              + PLACEHOLDER
              + "\": that text is what a secret prints, so a store saved it without calling"
              + " expose()");
    }
    return new Secret(value);
  }

  /**
   * Like {@link #of(String)}, but passes {@code null} through.
   *
   * @param value the secret value, or {@code null}
   * @return the secret, or {@code null}
   * @throws IllegalArgumentException when {@code value} is the placeholder text
   */
  public static @Nullable Secret ofNullable(@Nullable String value) {
    return value == null ? null : of(value);
  }

  /**
   * Whether {@code value} is the text a secret prints instead of its value. The library refuses it
   * as a presented credential before any store lookup.
   *
   * @param value the text to check
   * @return whether it is {@value #PLACEHOLDER}
   */
  public static boolean isPlaceholder(@Nullable String value) {
    return PLACEHOLDER.equals(value);
  }

  /**
   * The secret value. Call it only where the value must leave the process or reach a store.
   *
   * @return the value
   */
  public String expose() {
    return value;
  }

  /**
   * Whether the secret is the empty string.
   *
   * @return whether the value is empty
   */
  public boolean isEmpty() {
    return value.isEmpty();
  }

  /**
   * Compares with another secret in constant time for a given length: the UTF-8 bytes are compared
   * in full, never stopping early.
   *
   * @param other the secret to compare with
   * @return whether the values are equal
   */
  public boolean matches(Secret other) {
    return matches(other.value);
  }

  /**
   * Compares with a presented string in constant time for a given length.
   *
   * @param other the string to compare with
   * @return whether the values are equal
   */
  public boolean matches(String other) {
    return MessageDigest.isEqual(
        value.getBytes(StandardCharsets.UTF_8), other.getBytes(StandardCharsets.UTF_8));
  }

  /**
   * Whether two optional secrets are both absent or hold the same value.
   *
   * @param a a secret, or {@code null}
   * @param b a secret, or {@code null}
   * @return whether they match
   */
  public static boolean same(@Nullable Secret a, @Nullable Secret b) {
    if (a == null || b == null) {
      return a == b;
    }
    return a.matches(b);
  }

  /**
   * The placeholder {@value #PLACEHOLDER}, never the value.
   *
   * @return the placeholder
   */
  @Override
  public String toString() {
    return PLACEHOLDER;
  }
}
