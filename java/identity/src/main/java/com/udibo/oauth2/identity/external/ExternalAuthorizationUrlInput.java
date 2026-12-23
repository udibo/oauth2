package com.udibo.oauth2.identity.external;

import com.udibo.oauth2.Secret;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What {@link ExternalProvider#buildAuthorizationUrl} builds from.
 *
 * @param redirectUri the callback URL registered with the provider
 * @param state the {@code state} to send
 * @param codeVerifier the PKCE code verifier to derive the S256 challenge from, when the provider
 *     uses PKCE
 * @param nonce the OIDC nonce to send, when the provider uses one
 * @param scopes the scopes to request
 * @param prompt the OIDC {@code prompt}, such as {@code select_account}, or {@code null}
 */
public record ExternalAuthorizationUrlInput(
    String redirectUri,
    String state,
    @Nullable Secret codeVerifier,
    @Nullable String nonce,
    List<String> scopes,
    @Nullable String prompt) {
  /**
   * Checks the fields.
   *
   * @param redirectUri the callback URL
   * @param state the state
   * @param codeVerifier the PKCE code verifier, or {@code null}
   * @param nonce the nonce, or {@code null}
   * @param scopes the scopes
   * @param prompt the prompt, or {@code null}
   */
  public ExternalAuthorizationUrlInput {
    Objects.requireNonNull(redirectUri, "redirectUri");
    Objects.requireNonNull(state, "state");
    scopes = List.copyOf(scopes);
  }
}
