package com.udibo.oauth2.identity.external;

/** How an OpenID Connect connector checks an ID token's {@code azp} (authorized party) claim. */
public enum AzpPolicy {
  /**
   * OpenID Connect Core 1.0 section 3.1.3.7: when the token carries several audiences or an {@code
   * azp} claim, {@code azp} must be this client id. The default.
   */
  CONDITIONAL("conditional"),
  /**
   * Skip the check, for a provider that reports another authorized party than the client redeeming
   * the code (Google's cross-client identity). {@code aud} is then the only check binding the token
   * to this client registration; use it only when a real provider forces it.
   */
  IGNORE("ignore");

  private final String value;

  AzpPolicy(String value) {
    this.value = value;
  }

  /**
   * The TypeScript string for this policy.
   *
   * @return {@code conditional} or {@code ignore}
   */
  public String value() {
    return value;
  }
}
