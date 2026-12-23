package com.udibo.oauth2.identity;

import java.nio.charset.StandardCharsets;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The account a new passkey is created for.
 *
 * @param id your stable user id. It becomes the credential's user handle (UTF-8, 1 to 64 bytes), so
 *     a passkey signs in the same account even after the person changes their email or username. Do
 *     not put personal data here
 * @param name the account name a passkey manager shows, typically an email or username
 * @param displayName a friendlier name a passkey manager may show, or {@code null} for {@code name}
 */
public record PasskeyUser(String id, String name, @Nullable String displayName) {
  /** The longest user id, in UTF-8 bytes (WebAuthn caps the user handle at 64). */
  public static final int MAX_USER_HANDLE_BYTES = 64;

  /**
   * Checks the user.
   *
   * @param id the user id
   * @param name the account name
   * @param displayName the display name, or {@code null}
   * @throws IllegalArgumentException when the id is empty or longer than 64 UTF-8 bytes
   */
  public PasskeyUser {
    Objects.requireNonNull(id, "id");
    Objects.requireNonNull(name, "name");
    int bytes = id.getBytes(StandardCharsets.UTF_8).length;
    if (bytes == 0 || bytes > MAX_USER_HANDLE_BYTES) {
      throw new IllegalArgumentException("user.id must be 1 to 64 UTF-8 bytes");
    }
  }

  /**
   * A user whose display name is the account name.
   *
   * @param id the user id
   * @param name the account name
   * @return the user
   * @throws IllegalArgumentException when the id is empty or longer than 64 UTF-8 bytes
   */
  public static PasskeyUser of(String id, String name) {
    return new PasskeyUser(id, name, null);
  }
}
