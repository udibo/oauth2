package com.udibo.oauth2;

import org.jspecify.annotations.Nullable;

/**
 * A {@link TokenStore} the authorization code grant can redeem codes through.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface AuthorizationCodeTokenStore<TClient extends Client, TUser extends User>
    extends TokenStore<TClient, TUser> {
  /**
   * Claims the presented {@code code} and saves {@code token}, issued from it, with its refresh
   * token when it has one, as one step, or does neither. Key the claim and the saved token on
   * {@code code}, never on {@code authorizationCode.code()}: {@code authorizationCode} is the
   * record the grant read, passed so the store can check the token against it. Concurrent calls for
   * one code save exactly one token. {@code token}'s code is already set to {@code code}.
   *
   * <p>After an exchange, the code service's {@code get} must answer {@code null} for the code, and
   * {@link #revokeCode} must find the token by it, with its {@code codeVerifierHash}; make the two
   * linearizable, as committing the claim and the insert in one transaction does.
   *
   * @param code the presented code
   * @param authorizationCode the record the grant read for it
   * @param token the token to save
   * @return {@code Exchanged} with the saved token, {@code Claimed} when the code was already
   *     claimed or never stored, or {@code Refused}
   * @throws Exception only when the store fails, leaving the code claimable
   */
  CodeExchangeOutcome<TClient, TUser> exchangeCode(
      String code,
      AuthorizationCode<TClient, TUser> authorizationCode,
      IssuedToken<TClient, TUser> token)
      throws Exception;

  /**
   * Revokes every token issued from {@code code}, and their rotation families as {@link
   * #revokeFamily} does, when a spent code is presented again (RFC 6749 section 4.1.2). Revokes
   * nothing and answers {@code false} when {@code client} is given and is not the client the tokens
   * were issued to, or when {@code codeVerifierHash} is given and is not the one they were saved
   * with: a party holding only a leaked code must not end the session it started.
   *
   * @param code the code
   * @param client the presenting client, or {@code null}
   * @param codeVerifierHash the presented verifier's hash, or {@code null}
   * @return whether tokens were issued from it and revoked
   * @throws Exception when the store fails
   */
  boolean revokeCode(String code, @Nullable TClient client, @Nullable String codeVerifierHash)
      throws Exception;
}
