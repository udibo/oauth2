package com.udibo.oauth2;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What the revocation endpoint reports when a presented refresh token that rotation already
 * replaced revokes its whole family.
 *
 * @param familyId the rotation family the presented token belonged to
 * @param client the client the presented token was issued to, which authenticated
 * @param user the user the presented token was issued for, or {@code null}
 * @param familyRevoked whether {@link TokenStore#revokeFamily} revoked anything
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public record RotatedOutRevocationEvent<TClient extends Client, TUser extends User>(
    String familyId, TClient client, @Nullable TUser user, boolean familyRevoked) {
  /** Checks the required fields. */
  public RotatedOutRevocationEvent {
    Objects.requireNonNull(familyId, "familyId");
    Objects.requireNonNull(client, "client");
  }
}
