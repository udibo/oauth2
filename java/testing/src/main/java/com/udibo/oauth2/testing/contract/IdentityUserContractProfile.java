package com.udibo.oauth2.testing.contract;

import java.util.Map;
import java.util.Objects;

/**
 * Application-shaped sign-up fields and lookup keys for one test user of the {@link
 * IdentityUserStoreContract}.
 *
 * @param profile valid sign-up fields for the application
 * @param identifier the identifier {@code findByIdentifier} must resolve for this profile
 * @param email the email {@code findByEmail} must resolve for this profile
 */
public record IdentityUserContractProfile(
    Map<String, Object> profile, String identifier, String email) {
  /**
   * Checks and copies the fields.
   *
   * @param profile the sign-up fields
   * @param identifier the sign-in identifier
   * @param email the email
   */
  public IdentityUserContractProfile {
    profile = Map.copyOf(profile);
    Objects.requireNonNull(identifier, "identifier");
    Objects.requireNonNull(email, "email");
  }
}
