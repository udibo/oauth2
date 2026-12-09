package com.udibo.oauth2;

import java.time.Instant;
import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * How and when the user authenticated, as a token records it (OpenID Connect {@code auth_time},
 * {@code acr} and {@code amr}).
 *
 * @param authTime when the user authenticated, or {@code null}
 * @param acr the authentication context class reference, or {@code null}
 * @param amr the authentication methods used, possibly empty
 */
public record AuthenticationContext(
    @Nullable Instant authTime, @Nullable String acr, List<String> amr) {
  /** Copies {@code amr}. */
  public AuthenticationContext {
    amr = List.copyOf(amr);
  }
}
