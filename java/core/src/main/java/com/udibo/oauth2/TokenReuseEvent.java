package com.udibo.oauth2;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A rotated-out refresh token was presented again by its own client, outside any replay grace: the
 * token was stolen or a client raced itself. {@link RefreshTokenGrant} revokes the family first,
 * then reports it.
 *
 * @param familyId the rotation family
 * @param client the client the replayed token was issued to
 * @param user the replayed token's user, or {@code null}
 * @param familyRevoked whether the revocation removed anything
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public record TokenReuseEvent<C extends Client, U extends User>(
    String familyId, C client, @Nullable U user, boolean familyRevoked) {
  /** Checks the required fields. */
  public TokenReuseEvent {
    Objects.requireNonNull(familyId, "familyId");
    Objects.requireNonNull(client, "client");
  }
}
