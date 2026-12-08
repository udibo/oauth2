package com.udibo.oauth2;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The result of {@link DirectClient#callback}: the token response and the values recorded at
 * sign-in. The PKCE verifier stays inside the storage boundary.
 *
 * @param token the validated token response
 * @param maxAge the {@code max_age} the request carried
 * @param returnTo the application URL recorded at sign-in, or {@code null}
 * @param replacesSession the session recorded at sign-in to end, or {@code null}
 * @param scopeForwarded whether the browser chose the scope, or {@code null} when not recorded
 */
public record CodeExchange(
    ClientToken token,
    Presence<Long> maxAge,
    @Nullable String returnTo,
    @Nullable Secret replacesSession,
    @Nullable Boolean scopeForwarded) {
  /** Checks the required fields. */
  public CodeExchange {
    Objects.requireNonNull(token, "token");
    Objects.requireNonNull(maxAge, "maxAge");
  }
}
