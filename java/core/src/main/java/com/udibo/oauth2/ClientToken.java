package com.udibo.oauth2;

import java.time.Instant;
import org.jspecify.annotations.Nullable;

/**
 * The credentials and metadata a {@link DirectClient} received from a token endpoint, after
 * validation. Every credential is a {@link Secret}, so printing the token prints placeholders.
 *
 * @param accessToken the access token
 * @param tokenType the token type as the server spelled it ({@code Bearer} or {@code DPoP})
 * @param refreshToken the refresh token, or {@code null}
 * @param idToken the validated ID token, or {@code null}
 * @param scope the granted scope when the response named one, or {@code null}
 * @param expiresAt when the access token expires, from {@code expires_in} and the client's clock,
 *     or {@code null} when the response gave no lifetime
 */
public record ClientToken(
    Secret accessToken,
    String tokenType,
    @Nullable Secret refreshToken,
    @Nullable Secret idToken,
    @Nullable Scope scope,
    @Nullable Instant expiresAt) {}
