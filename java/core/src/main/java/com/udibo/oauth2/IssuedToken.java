package com.udibo.oauth2;

import java.util.Objects;

/**
 * What a grant issues: an access token alone, or one with a refresh token.
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public sealed interface IssuedToken<C extends Client, U extends User> {
  /**
   * The access token.
   *
   * @return the access token
   */
  Token<C, U> token();

  /**
   * An access token alone.
   *
   * @param token the access token
   * @param <C> the application's client type
   * @param <U> the application's user type
   */
  record Access<C extends Client, U extends User>(Token<C, U> token) implements IssuedToken<C, U> {
    /** Checks the token. */
    public Access {
      Objects.requireNonNull(token, "token");
    }
  }

  /**
   * An access token with a refresh token.
   *
   * @param refresh the record holding both
   * @param <C> the application's client type
   * @param <U> the application's user type
   */
  record WithRefresh<C extends Client, U extends User>(RefreshToken<C, U> refresh)
      implements IssuedToken<C, U> {
    /** Checks the record. */
    public WithRefresh {
      Objects.requireNonNull(refresh, "refresh");
    }

    @Override
    public Token<C, U> token() {
      return refresh.token();
    }
  }
}
