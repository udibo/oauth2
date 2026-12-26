package com.udibo.oauth2.bff;

import org.jspecify.annotations.Nullable;

/**
 * Verifies an OpenID Connect Back-Channel Logout token: its signature against the issuer's keys,
 * {@code iss}, {@code aud}, {@code iat}, {@code exp}, the {@code events} member and the absence of
 * {@code nonce}. Apply the shared 120-second ID token clock tolerance to issuance, validity and
 * expiry. Configure a shared replay store on {@link BackchannelLogout} to retain each verified
 * token identifier through the entire tolerance period.
 */
@FunctionalInterface
public interface LogoutTokenVerifier {
  /**
   * Verifies a logout token.
   *
   * @param logoutToken the compact JWT the issuer posted
   * @return the sessions it ends (its {@code sub} and {@code sid}), or {@code null} when the token
   *     is refused
   * @throws Exception when verification cannot complete; the BFF answers as for a refused token
   */
  @Nullable LogoutCriteria verifyLogoutToken(String logoutToken) throws Exception;
}
