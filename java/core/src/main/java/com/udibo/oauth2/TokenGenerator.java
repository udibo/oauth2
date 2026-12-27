package com.udibo.oauth2;

import java.util.UUID;

/**
 * Mints token strings. The grants use one with their other services. Use {@link #opaque()} for
 * random opaque tokens. Whether a refresh token is issued at all is the grant's setting, not the
 * generator's.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface TokenGenerator<TClient extends Client, TUser extends User> {
  /**
   * Mints an access token for {@code request}.
   *
   * @param request what the grant issues
   * @return the token value
   * @throws Exception when it cannot be minted
   */
  Secret generateAccessToken(AccessTokenRequest<TClient, TUser> request) throws Exception;

  /**
   * Mints a refresh token for {@code request}.
   *
   * @param request what the grant issues
   * @return the token value
   * @throws Exception when it cannot be minted
   */
  Secret generateRefreshToken(RefreshTokenRequest<TClient, TUser> request) throws Exception;

  /**
   * A generator that mints random opaque tokens (random UUIDs) for both access and refresh tokens.
   * A resource server validates them by looking them up in the token store.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the generator
   */
  static <TClient extends Client, TUser extends User> TokenGenerator<TClient, TUser> opaque() {
    return new TokenGenerator<>() {
      @Override
      public Secret generateAccessToken(AccessTokenRequest<TClient, TUser> request) {
        return Secret.of(UUID.randomUUID().toString());
      }

      @Override
      public Secret generateRefreshToken(RefreshTokenRequest<TClient, TUser> request) {
        return Secret.of(UUID.randomUUID().toString());
      }
    };
  }
}
