package com.udibo.oauth2.identity.external;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The normalized fields an {@link OAuth2ProfileMapper} picks out of a provider profile.
 *
 * @param subject the provider's stable user id; an empty one fails the sign-in
 * @param email the email address, or {@code null}
 * @param emailVerified whether the provider asserted the email is verified
 * @param name the display name, or {@code null}
 * @param givenName the given name, or {@code null}
 * @param familyName the family name, or {@code null}
 * @param picture the picture URL, or {@code null}
 */
public record OAuth2ProfileMapping(
    String subject,
    @Nullable String email,
    boolean emailVerified,
    @Nullable String name,
    @Nullable String givenName,
    @Nullable String familyName,
    @Nullable String picture) {
  /**
   * Checks the fields.
   *
   * @param subject the provider's stable user id
   * @param email the email address, or {@code null}
   * @param emailVerified whether the provider asserted the email is verified
   * @param name the display name, or {@code null}
   * @param givenName the given name, or {@code null}
   * @param familyName the family name, or {@code null}
   * @param picture the picture URL, or {@code null}
   */
  public OAuth2ProfileMapping {
    Objects.requireNonNull(subject, "subject");
  }

  /**
   * A mapping with only a subject.
   *
   * @param subject the provider's stable user id
   * @return the mapping
   */
  public static OAuth2ProfileMapping of(String subject) {
    return new OAuth2ProfileMapping(subject, null, false, null, null, null, null);
  }

  /**
   * This mapping with an email.
   *
   * @param email the email address, or {@code null}
   * @param verified whether the provider asserted it is verified
   * @return the new mapping
   */
  public OAuth2ProfileMapping withEmail(@Nullable String email, boolean verified) {
    return new OAuth2ProfileMapping(subject, email, verified, name, givenName, familyName, picture);
  }

  /**
   * This mapping with names.
   *
   * @param name the display name, or {@code null}
   * @param givenName the given name, or {@code null}
   * @param familyName the family name, or {@code null}
   * @return the new mapping
   */
  public OAuth2ProfileMapping withNames(
      @Nullable String name, @Nullable String givenName, @Nullable String familyName) {
    return new OAuth2ProfileMapping(
        subject, email, emailVerified, name, givenName, familyName, picture);
  }

  /**
   * This mapping with a picture.
   *
   * @param picture the picture URL, or {@code null}
   * @return the new mapping
   */
  public OAuth2ProfileMapping withPicture(@Nullable String picture) {
    return new OAuth2ProfileMapping(
        subject, email, emailVerified, name, givenName, familyName, picture);
  }
}
