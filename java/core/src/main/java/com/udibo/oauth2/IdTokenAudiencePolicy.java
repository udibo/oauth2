package com.udibo.oauth2;

/** How {@link DirectClient#verifyIdToken} treats the {@code aud} and {@code azp} claims. */
public enum IdTokenAudiencePolicy {
  /** A single audience, this client, and an {@code azp}, when present, naming this client. */
  SOLE_AUDIENCE,
  /**
   * This client among the audiences; an {@code azp} naming this client is required when there are
   * several audiences or an {@code azp} is present.
   */
  CONDITIONAL_AUTHORIZED_PARTY,
  /**
   * This client among the audiences, whatever {@code azp} says: cross-client identity at providers
   * such as Google. The token must still be signed by the issuer and addressed to this client.
   */
  AUDIENCE_ONLY
}
