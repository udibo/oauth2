package com.udibo.oauth2;

import java.util.Objects;

/**
 * What asks {@link ResourcePolicy#acceptedResource} for a decision.
 *
 * @param grantType the grant asking: {@code client_credentials} at the token endpoint, or {@code
 *     authorization_code} at the authorization endpoint; a custom grant may pass its own {@code
 *     grant_type}
 */
public record ResourcePolicyContext(String grantType) {
  /** Checks the grant type. */
  public ResourcePolicyContext {
    Objects.requireNonNull(grantType, "grantType");
  }
}
