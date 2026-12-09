package com.udibo.oauth2.identity.external;

import java.util.List;

/**
 * What a connector provides for {@link ExternalAuthFlow} to drive it. The flow owns state, expiry
 * and callback errors; the provider owns the wire protocol. Implement it only for a provider the
 * built-in connectors cannot cover.
 */
public interface ExternalProvider {
  /**
   * The stable id used in profiles and error messages.
   *
   * @return the id, such as {@code google}
   */
  String id();

  /**
   * The human-readable name.
   *
   * @return the name, such as {@code Google}
   */
  String displayName();

  /**
   * The scopes requested when the caller names none.
   *
   * @return the scopes
   */
  List<String> defaultScopes();

  /**
   * Whether the flow generates a PKCE code verifier.
   *
   * @return {@code true} to use PKCE
   */
  boolean usesPkce();

  /**
   * Whether the flow generates an OIDC nonce.
   *
   * @return {@code true} to send a nonce
   */
  boolean usesNonce();

  /**
   * Builds the provider's authorization URL.
   *
   * @param input the state, PKCE verifier, nonce, scopes and prompt
   * @return the URL to redirect the browser to
   * @throws ExternalAuthException {@code configuration} when the authorization endpoint cannot be
   *     resolved
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception any other failure
   */
  String buildAuthorizationUrl(ExternalAuthorizationUrlInput input) throws Exception;

  /**
   * Redeems the code and answers the verified, normalized profile.
   *
   * @param input the code, redirect URI, PKCE verifier, nonce and callback issuer
   * @return the profile
   * @throws ExternalAuthException {@code provider_error} when the exchange or a profile read fails,
   *     {@code nonce_mismatch} when the ID token nonce is not the input's, and {@code
   *     invalid_callback} when the input's {@code iss} is refused
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception any other failure
   */
  ExternalProfile fetchProfile(ExternalProfileInput input) throws Exception;
}
