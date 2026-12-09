package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import org.jspecify.annotations.Nullable;

/**
 * A user's TOTP state as the store keeps it. The secrets are symmetric keys: encrypt them at rest.
 * A record may hold only a pending secret (enrollment started) or only an active one.
 *
 * @param secretBase32 the active, confirmed secret, or {@code null} until enrollment is confirmed
 * @param lastStep the highest time step a code was accepted for (the replay guard), or {@code
 *     null}; present whenever {@code secretBase32} is
 * @param pendingSecretBase32 a generated, unconfirmed secret, or {@code null}
 */
public record MfaTotpRecord(
    @Nullable Secret secretBase32, @Nullable Long lastStep, @Nullable Secret pendingSecretBase32) {}
