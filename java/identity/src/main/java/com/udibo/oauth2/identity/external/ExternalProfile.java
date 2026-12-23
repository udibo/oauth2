package com.udibo.oauth2.identity.external;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A verified, normalized profile from a provider. {@link #toString()} lists the names in {@link
 * #raw()} but not their values, which can hold the provider's tokens.
 *
 * @param provider the provider id, such as {@code google}
 * @param subject the provider's stable id for the user (OIDC {@code sub}, GitHub user id). Key
 *     identities by {@code (provider, subject)}, never by email
 * @param email the user's email address, when shared
 * @param emailVerified {@code true} only when the provider asserted the email is verified. Never
 *     link accounts on an unverified email
 * @param name the display name, when shared
 * @param givenName the given name, when shared
 * @param familyName the family name, when shared
 * @param picture the picture URL, when shared
 * @param raw the provider's raw claims or profile, as parsed JSON
 */
public record ExternalProfile(
    String provider,
    String subject,
    @Nullable String email,
    boolean emailVerified,
    @Nullable String name,
    @Nullable String givenName,
    @Nullable String familyName,
    @Nullable String picture,
    Map<String, @Nullable Object> raw) {
  /**
   * Checks the fields and copies {@code raw}.
   *
   * @param provider the provider id
   * @param subject the provider's id for the user
   * @param email the email, or {@code null}
   * @param emailVerified whether the provider verified the email
   * @param name the display name, or {@code null}
   * @param givenName the given name, or {@code null}
   * @param familyName the family name, or {@code null}
   * @param picture the picture URL, or {@code null}
   * @param raw the raw claims or profile
   */
  public ExternalProfile(
      String provider,
      String subject,
      @Nullable String email,
      boolean emailVerified,
      @Nullable String name,
      @Nullable String givenName,
      @Nullable String familyName,
      @Nullable String picture,
      Map<String, @Nullable Object> raw) {
    this.provider = Objects.requireNonNull(provider, "provider");
    this.subject = Objects.requireNonNull(subject, "subject");
    this.email = email;
    this.emailVerified = emailVerified;
    this.name = name;
    this.givenName = givenName;
    this.familyName = familyName;
    this.picture = picture;
    Map<String, @Nullable Object> copy = new LinkedHashMap<>(raw);
    this.raw = Collections.unmodifiableMap(copy);
  }

  /**
   * A profile with only the provider and subject set.
   *
   * @param provider the provider id
   * @param subject the provider's id for the user
   * @return the profile
   */
  public static ExternalProfile of(String provider, String subject) {
    return new ExternalProfile(provider, subject, null, false, null, null, null, null, Map.of());
  }

  @Override
  public String toString() {
    return "ExternalProfile[provider="
        + provider
        + ", subject="
        + subject
        + ", email="
        + email
        + ", emailVerified="
        + emailVerified
        + ", name="
        + name
        + ", givenName="
        + givenName
        + ", familyName="
        + familyName
        + ", picture="
        + picture
        + ", raw="
        + raw.keySet()
        + "]";
  }
}
