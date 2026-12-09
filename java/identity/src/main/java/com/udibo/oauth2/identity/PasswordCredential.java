package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A stored password credential: the hash, the salt it used, and the work factor behind it. Persist
 * all three. A credential with no {@code params} is PBKDF2-SHA-256 at {@link
 * Passwords#LEGACY_PBKDF2_ITERATIONS}. The hash and salt are {@link Secret}s, so {@code toString()}
 * never prints them.
 *
 * @param hash the hex-encoded digest
 * @param salt the hex-encoded random salt
 * @param params the algorithm and work factor, or {@code null} for the legacy default
 */
public record PasswordCredential(Secret hash, Secret salt, @Nullable PasswordHashParams params) {
  /**
   * Checks the hash and salt are present.
   *
   * @param hash the digest
   * @param salt the salt
   * @param params the work factor, or {@code null}
   */
  public PasswordCredential {
    Objects.requireNonNull(hash, "hash");
    Objects.requireNonNull(salt, "salt");
  }
}
