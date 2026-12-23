package com.udibo.oauth2.identity;

import java.time.Instant;
import java.util.Objects;

/**
 * A verified use of a passkey, for {@link PasskeyStore#recordUse}.
 *
 * @param previousSignCount the sign count read before verification: the compare-and-set guard
 * @param signCount the sign count the authenticator just reported
 * @param backedUp the backup state the authenticator just reported
 * @param usedAt when the passkey was used
 */
public record PasskeyUse(long previousSignCount, long signCount, boolean backedUp, Instant usedAt) {
  /** Checks the required fields. */
  public PasskeyUse {
    Objects.requireNonNull(usedAt, "usedAt");
  }
}
