package com.udibo.oauth2.identity;

import java.util.Locale;

/**
 * The text rules for sign-in identifiers ({@code spec/text.yaml}): the text-whitespace set,
 * identifier classification and the email lookup key.
 */
public final class Identifiers {
  private Identifiers() {}

  /**
   * Whether a code point is in the text-whitespace set: U+0009 to U+000D, U+0020, U+00A0, U+1680,
   * U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F, U+3000 and U+FEFF. U+0085, U+180E and U+200B
   * are not.
   *
   * @param codePoint a Unicode code point
   * @return whether trimming removes it
   */
  public static boolean isTextWhitespace(int codePoint) {
    return (codePoint >= 0x09 && codePoint <= 0x0d)
        || codePoint == 0x20
        || codePoint == 0xa0
        || codePoint == 0x1680
        || (codePoint >= 0x2000 && codePoint <= 0x200a)
        || codePoint == 0x2028
        || codePoint == 0x2029
        || codePoint == 0x202f
        || codePoint == 0x205f
        || codePoint == 0x3000
        || codePoint == 0xfeff;
  }

  /**
   * Removes text whitespace from both ends, keeping inner whitespace.
   *
   * @param text the text to trim
   * @return the trimmed text
   */
  public static String trim(String text) {
    int start = 0;
    int end = text.length();
    // Every code point in the set is in the Basic Multilingual Plane, so chars suffice.
    while (start < end && isTextWhitespace(text.charAt(start))) {
      start++;
    }
    while (end > start && isTextWhitespace(text.charAt(end - 1))) {
      end--;
    }
    return text.substring(start, end);
  }

  /**
   * Classifies a sign-in identifier after trimming it: an email when it contains {@code @};
   * otherwise a phone number when it holds at least seven ASCII digits and is made only of an
   * optional leading {@code +} followed by ASCII digits, text whitespace, {@code -}, {@code (},
   * {@code )} and {@code .}; otherwise a username.
   *
   * @param identifier the identifier as typed
   * @return its kind
   */
  public static IdentifierKind classify(String identifier) {
    String value = trim(identifier);
    if (value.indexOf('@') >= 0) {
      return IdentifierKind.EMAIL;
    }
    int digits = 0;
    int start = value.startsWith("+") ? 1 : 0;
    if (start == value.length()) {
      return IdentifierKind.USERNAME;
    }
    for (int i = start; i < value.length(); i++) {
      char c = value.charAt(i);
      if (c >= '0' && c <= '9') {
        digits++;
      } else if (!isTextWhitespace(c) && c != '-' && c != '(' && c != ')' && c != '.') {
        return IdentifierKind.USERNAME;
      }
    }
    return digits >= 7 ? IdentifierKind.PHONE : IdentifierKind.USERNAME;
  }

  /**
   * The lookup key an email address folds to: trimmed of text whitespace, then lowercased with
   * Unicode default full lowercasing (Final_Sigma included, no locale rule, no normalization).
   *
   * @param email the email address as typed
   * @return its lookup key
   */
  public static String foldEmail(String email) {
    // Locale.ROOT is Java's Unicode default full lowercasing: SpecialCasing without a language.
    return trim(email).toLowerCase(Locale.ROOT);
  }
}
