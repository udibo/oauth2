package com.udibo.oauth2.identity;

import java.time.Instant;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The server-side half of one ceremony, held in a {@link PasskeyChallengeStore}.
 *
 * @param challenge the base64url challenge the browser must sign
 * @param ceremony which ceremony issued it
 * @param rpId the RP ID the ceremony runs under
 * @param userId the user the ceremony is bound to: always set for registration, set for sign-in
 *     only when the user was already identified
 * @param expiresAt when the challenge stops being accepted
 */
public record PasskeyChallenge(
    String challenge,
    PasskeyCeremonyKind ceremony,
    String rpId,
    @Nullable String userId,
    Instant expiresAt) {
  /** Checks the required fields. */
  public PasskeyChallenge {
    Objects.requireNonNull(challenge, "challenge");
    Objects.requireNonNull(ceremony, "ceremony");
    Objects.requireNonNull(rpId, "rpId");
    Objects.requireNonNull(expiresAt, "expiresAt");
  }
}
