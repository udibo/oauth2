package com.udibo.oauth2;

import org.jspecify.annotations.Nullable;

/**
 * Turns an access token into the {@link Token} it stands for. A resource server only ever calls
 * {@link #getToken}: anything the reader cannot validate comes back {@code null}, which the
 * resource server answers with {@code invalid_token}; exceptions are for transport failures and
 * misconfiguration.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
@FunctionalInterface
public interface TokenReader<TClient extends Client, TUser extends User> {
  /**
   * Validates an access token.
   *
   * @param accessToken the access token as presented
   * @return the token, or {@code null} when it is unknown, invalid, expired or revoked
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the reader cannot reach what it validates against
   */
  @Nullable Token<TClient, TUser> getToken(String accessToken) throws Exception;
}
