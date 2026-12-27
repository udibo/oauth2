package com.udibo.oauth2;

/**
 * The token store the device authorization grant needs: a {@link TokenStore} that also redeems an
 * approved device authorization for its token atomically. {@code DeviceCodeExchangeContract} in the
 * testing artifact checks an implementation.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface DeviceCodeTokenStore<TClient extends Client, TUser extends User>
    extends TokenStore<TClient, TUser> {
  /**
   * Redeems the approved device authorization for the presented {@code deviceCode} in one atomic
   * step: claims it as {@link DeviceAuthorizationService#revoke} would, removing it by both of its
   * codes, and persists {@code token}, the token issued from it, or does neither. Key the claim on
   * {@code deviceCode}, never on {@code authorization.deviceCode()}. Concurrent calls for one
   * device code persist exactly one token.
   *
   * <p>Answer {@link CodeExchangeOutcome.Exchanged} with the saved token, {@link
   * CodeExchangeOutcome.Claimed} with nothing persisted when the authorization was already claimed
   * or never stored, or {@link CodeExchangeOutcome.Refused} with nothing persisted when the store
   * will not issue this token. Throw only when the store fails, and leave the authorization
   * claimable then, so the device's next poll can still redeem it; committing the delete and the
   * insert in one database transaction meets this. A thrown {@link OAuth2Exception} with a status
   * below 500 is read as refused; a refused error with a status of 500 or more is read as a
   * failure.
   *
   * @param deviceCode the device code the client presented
   * @param authorization the record the grant read for it
   * @param token the token issued from it
   * @return the outcome
   * @throws Exception when the store fails
   */
  CodeExchangeOutcome<TClient, TUser> exchangeDeviceCode(
      String deviceCode,
      DeviceAuthorization<TClient, TUser> authorization,
      IssuedToken<TClient, TUser> token)
      throws Exception;
}
