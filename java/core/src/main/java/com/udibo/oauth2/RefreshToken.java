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
 * @param refreshScope original grant, or {@code null} when the access scope applies
 * @param rotatedAt when the refresh grant rotated this token out, or {@code null}
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public record RefreshToken<TClient extends Client, TUser extends User>(
    Token<TClient, TUser> token,
    Secret refreshToken,
    @Nullable Instant refreshTokenExpiresAt,
    @Nullable String familyId,
    @Nullable Instant familyCreatedAt,
    @Nullable Instant rotatedAt,
    @Nullable Scope refreshScope) {

  /**
   * Uses the accompanying access scope as the original grant.
   *
   * @param token the access token and its scope
   * @param refreshToken the refresh credential
   * @param refreshTokenExpiresAt the refresh expiry, or {@code null}
   * @param familyId the rotation family identifier, or {@code null}
   * @param familyCreatedAt the original family creation time, or {@code null}
   * @param rotatedAt the rotation time, or {@code null} for a live credential
   */
  public RefreshToken(
      Token<TClient, TUser> token,
      Secret refreshToken,
      @Nullable Instant refreshTokenExpiresAt,
      @Nullable String familyId,
      @Nullable Instant familyCreatedAt,
      @Nullable Instant rotatedAt) {
    this(token, refreshToken, refreshTokenExpiresAt, familyId, familyCreatedAt, rotatedAt, null);
  }

  /**
   * Returns this pair with the original grant stored separately from the access scope.
   *
   * @param value the original grant, or {@code null} to use the access scope
   * @return a copy with the supplied refresh scope
   */
  public RefreshToken<TClient, TUser> withRefreshScope(@Nullable Scope value) {
    return new RefreshToken<>(
        token, refreshToken, refreshTokenExpiresAt, familyId, familyCreatedAt, rotatedAt, value);
  }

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
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the record
   */
  public static <TClient extends Client, TUser extends User> RefreshToken<TClient, TUser> of(
      Token<TClient, TUser> token, Secret refreshToken) {
    return new RefreshToken<>(token, refreshToken, null, null, null, null);
  }

  /**
   * This record with another access token.
   *
   * @param value the access token
   * @return the copy
   */
  public RefreshToken<TClient, TUser> withToken(Token<TClient, TUser> value) {
    return new RefreshToken<>(
        value,
        refreshToken,
        refreshTokenExpiresAt,
        familyId,
        familyCreatedAt,
        rotatedAt,
        refreshScope);
  }

  /**
   * This record with another refresh token expiry.
   *
   * @param value the expiry, or {@code null}
   * @return the copy
   */
  public RefreshToken<TClient, TUser> withRefreshTokenExpiresAt(@Nullable Instant value) {
    return new RefreshToken<>(
        token, refreshToken, value, familyId, familyCreatedAt, rotatedAt, refreshScope);
  }

  /**
   * This record in another rotation family.
   *
   * @param id the family id, or {@code null}
   * @param createdAt when the family was first issued, or {@code null}
   * @return the copy
   */
  public RefreshToken<TClient, TUser> withFamily(@Nullable String id, @Nullable Instant createdAt) {
    return new RefreshToken<>(
        token, refreshToken, refreshTokenExpiresAt, id, createdAt, rotatedAt, refreshScope);
  }

  /**
   * This record with another rotation time.
   *
   * @param value when it was rotated out, or {@code null}
   * @return the copy
   */
  public RefreshToken<TClient, TUser> withRotatedAt(@Nullable Instant value) {
    return new RefreshToken<>(
        token, refreshToken, refreshTokenExpiresAt, familyId, familyCreatedAt, value, refreshScope);
  }
}
