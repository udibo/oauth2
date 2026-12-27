package com.udibo.oauth2.identity;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The work factor a stored credential was produced with, so a credential describes itself and a
 * later default change can tell old hashes from new.
 *
 * @param algorithm the algorithm identifier; {@link PasswordIdentityService} mints only {@link
 *     Passwords#PBKDF2_SHA256}
 * @param iterations the iteration count the hash was derived with
 * @param settings exact algorithm-specific settings, absent for PBKDF2
 */
public record PasswordHashParams(String algorithm, int iterations, @Nullable String settings) {
  /**
   * Reconstruct a credential without additional settings.
   *
   * @param algorithm the algorithm identifier
   * @param iterations the iteration count
   */
  public PasswordHashParams(String algorithm, int iterations) {
    this(algorithm, iterations, null);
  }

  /**
   * Checks the algorithm is present.
   *
   * @param algorithm the algorithm identifier
   * @param iterations the iteration count
   * @param settings exact algorithm-specific settings
   */
  public PasswordHashParams {
    Objects.requireNonNull(algorithm, "algorithm");
  }
}
