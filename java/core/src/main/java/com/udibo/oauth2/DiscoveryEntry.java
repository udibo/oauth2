package com.udibo.oauth2;

import java.time.Instant;

/**
 * What {@link DiscoveryCache#resolve} answers with: an issuer's metadata document and the moment it
 * stops being fresh.
 *
 * <p>A reader may hold the document without calling {@code resolve} again until {@code expiresAt},
 * so a cache that costs a round trip is read once per entry lifetime.
 *
 * @param metadata the metadata document as JSON text; a {@code String}, so every caller gets a
 *     value no other caller can change
 * @param expiresAt when the document stops being fresh; never later than the entry's own expiry.
 *     {@link Instant#MAX} never expires, and a moment in the past makes every lookup call {@code
 *     resolve}
 */
public record DiscoveryEntry(String metadata, Instant expiresAt) {}
