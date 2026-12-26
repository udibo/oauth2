package com.udibo.oauth2;

import java.util.Objects;

/**
 * What a grant issues: an access token alone, or one with a refresh token.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public sealed interface IssuedToken<TClient extends Client, TUser extends User> {
  /**
   * The access token.
   *
   * @return the access token
   */
  Token<TClient, TUser> token();

  /**
   * An access token alone.
   *
   * @param token the access token
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  record Access<TClient extends Client, TUser extends User>(Token<TClient, TUser> token)
      implements IssuedToken<TClient, TUser> {
    /** Checks the token. */
    public Access {
      Objects.requireNonNull(token, "token");
    }
  }

  /**
   * An access token with a refresh token.
   *
   * @param refresh the record holding both
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  record WithRefresh<TClient extends Client, TUser extends User>(
      RefreshToken<TClient, TUser> refresh) implements IssuedToken<TClient, TUser> {
    /** Checks the record. */
    public WithRefresh {
      Objects.requireNonNull(refresh, "refresh");
    }

    @Override
    public Token<TClient, TUser> token() {
      return refresh.token();
    }
  }
}
