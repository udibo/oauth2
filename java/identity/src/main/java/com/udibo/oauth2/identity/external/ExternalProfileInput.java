package com.udibo.oauth2.identity.external;

import com.udibo.oauth2.Secret;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What {@link ExternalProvider#fetchProfile} redeems.
 *
 * @param code the callback's authorization code
 * @param redirectUri the redirect URI the flow started with
 * @param codeVerifier the PKCE code verifier, when PKCE was used
 * @param nonce the nonce the ID token must carry, when one was sent
 * @param iss the callback's {@code iss} (RFC 9207), when it carried one. Refuse the callback before
 *     redeeming {@code code} when this is not exactly the provider's issuer, or is missing from a
 *     provider that advertises {@code authorization_response_iss_parameter_supported}
 */
public record ExternalProfileInput(
    Secret code,
    String redirectUri,
    @Nullable Secret codeVerifier,
    @Nullable String nonce,
    @Nullable String iss) {
  /**
   * Checks the fields.
   *
   * @param code the authorization code
   * @param redirectUri the redirect URI
   * @param codeVerifier the PKCE code verifier, or {@code null}
   * @param nonce the nonce, or {@code null}
   * @param iss the callback issuer, or {@code null}
   */
  public ExternalProfileInput {
    Objects.requireNonNull(code, "code");
    Objects.requireNonNull(redirectUri, "redirectUri");
  }
}
