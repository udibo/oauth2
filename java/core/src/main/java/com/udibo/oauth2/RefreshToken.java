package com.udibo.oauth2;

import java.time.Instant;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * An access token with its refresh token, as a {@link TokenStore} keeps it. The access token in
 * {@link #token()} may be empty on a record a store returns from a refresh-token lookup: the server
 * never reads it there, so a store that keeps only digests need not recover it.
 *
 * @param token the access token and everything it carries
 * @param refreshToken the refresh token
 * @param refreshTokenExpiresAt when the refresh token expires, or {@code null}
 * @param familyId the rotation family, assigned at first issuance and inherited by every rotation,
 *     or {@code null}
 * @param familyCreatedAt when the family was first issued, anchoring its absolute expiry; stores
 *     must persist and restore it; or {@code null}
 * @param rotatedAt when the refresh grant rotated this token out, or {@code null}
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public record RefreshToken<C extends Client, U extends User>(
    Token<C, U> token,
    Secret refreshToken,
    @Nullable Instant refreshTokenExpiresAt,
    @Nullable String familyId,
    @Nullable Instant familyCreatedAt,
    @Nullable Instant rotatedAt) {
  /** Checks the required fields. */
  public RefreshToken {
    Objects.requireNonNull(token, "token");
    Objects.requireNonNull(refreshToken, "refreshToken");
  }

  /**
   * A record for {@code token} and {@code refreshToken} with every optional field empty.
   *
   * @param token the access token
   * @param refreshToken the refresh token
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the record
   */
  public static <C extends Client, U extends User> RefreshToken<C, U> of(
      Token<C, U> token, Secret refreshToken) {
    return new RefreshToken<>(token, refreshToken, null, null, null, null);
  }

  /**
   * This record with another access token.
   *
   * @param value the access token
   * @return the copy
   */
  public RefreshToken<C, U> withToken(Token<C, U> value) {
    return new RefreshToken<>(
        value, refreshToken, refreshTokenExpiresAt, familyId, familyCreatedAt, rotatedAt);
  }

  /**
   * This record with another refresh token expiry.
   *
   * @param value the expiry, or {@code null}
   * @return the copy
   */
  public RefreshToken<C, U> withRefreshTokenExpiresAt(@Nullable Instant value) {
    return new RefreshToken<>(token, refreshToken, value, familyId, familyCreatedAt, rotatedAt);
  }

  /**
   * This record in another rotation family.
   *
   * @param id the family id, or {@code null}
   * @param createdAt when the family was first issued, or {@code null}
   * @return the copy
   */
  public RefreshToken<C, U> withFamily(@Nullable String id, @Nullable Instant createdAt) {
    return new RefreshToken<>(token, refreshToken, refreshTokenExpiresAt, id, createdAt, rotatedAt);
  }

  /**
   * This record with another rotation time.
   *
   * @param value when it was rotated out, or {@code null}
   * @return the copy
   */
  public RefreshToken<C, U> withRotatedAt(@Nullable Instant value) {
    return new RefreshToken<>(
        token, refreshToken, refreshTokenExpiresAt, familyId, familyCreatedAt, value);
  }
}
