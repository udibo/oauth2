package com.udibo.oauth2;

import org.jspecify.annotations.Nullable;

/**
 * Names one login in an application's {@link ClientCredentialStore}. The client fills in everything
 * but the session id, so a stored credential is only ever reused by the issuer, client, token
 * endpoint and DPoP key it was issued to.
 *
 * @param sessionId the application's id for the user's session
 * @param issuer the client's configured issuer, or {@code null}
 * @param clientId the client id
 * @param tokenEndpoint the configured token endpoint, or {@code null} when discovery supplies it
 * @param keyThumbprint the DPoP key's JWK thumbprint, or {@code null} for Bearer tokens
 */
public record ClientCredentialKey(
    String sessionId,
    @Nullable String issuer,
    String clientId,
    @Nullable String tokenEndpoint,
    @Nullable String keyThumbprint) {

  /**
   * Checks that the session id is present.
   *
   * @throws IllegalArgumentException when {@code sessionId} is empty
   */
  public ClientCredentialKey {
    if (sessionId.isEmpty()) {
      throw new IllegalArgumentException("a session id is required");
    }
  }
}
