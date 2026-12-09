package com.udibo.oauth2.identity;

/** How a sign-in identifier was classified ({@link Identifiers#classify}). */
public enum IdentifierKind {
  /** The identifier contains {@code @}. */
  EMAIL,
  /** Any identifier that is neither an email nor a phone number. */
  USERNAME,
  /** At least seven ASCII digits, with only phone punctuation around them. */
  PHONE
}
