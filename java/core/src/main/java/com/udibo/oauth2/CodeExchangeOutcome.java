package com.udibo.oauth2;

import java.util.Objects;

/**
 * What {@link AuthorizationCodeTokenStore#exchangeCode} answers. A store failure, which must leave
 * the code claimable, is an exception instead. {@code spec/exchange.yaml} states what the grants do
 * with each outcome. TypeScript calls this {@code CodeExchange}; in Java that name is the direct
 * client's callback result.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public sealed interface CodeExchangeOutcome<TClient extends Client, TUser extends User> {
  /**
   * The store claimed the code and saved this token.
   *
   * @param token the saved token
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  record Exchanged<TClient extends Client, TUser extends User>(IssuedToken<TClient, TUser> token)
      implements CodeExchangeOutcome<TClient, TUser> {
    /** Checks the token. */
    public Exchanged {
      Objects.requireNonNull(token, "token");
    }
  }

  /**
   * The code was already claimed, or never stored; nothing was saved. The grant answers {@code
   * invalid_grant} and checks the presentation for replay.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  record Claimed<TClient extends Client, TUser extends User>()
      implements CodeExchangeOutcome<TClient, TUser> {}

  /**
   * The store will not issue a token for this code; nothing was saved. The grant spends the code
   * and answers with this error, whose status must be below 500.
   *
   * @param error the refusal
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  record Refused<TClient extends Client, TUser extends User>(OAuth2Exception error)
      implements CodeExchangeOutcome<TClient, TUser> {
    /** Checks the error. */
    public Refused {
      Objects.requireNonNull(error, "error");
    }
  }
}
