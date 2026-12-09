package com.udibo.oauth2;

import java.security.SecureRandom;

/** The default device flow user code generator. */
final class UserCodes {
  private static final String ALPHABET = "BCDFGHJKLMNPQRSTVWXYZ23456789";
  private static final SecureRandom RANDOM = new SecureRandom();

  private UserCodes() {}

  /** A random user code in {@code XXXX-XXXX} form. */
  static String generate() {
    StringBuilder code = new StringBuilder(9);
    for (int i = 0; i < 8; i++) {
      code.append(ALPHABET.charAt(RANDOM.nextInt(ALPHABET.length())));
      if (i == 3) {
        code.append('-');
      }
    }
    return code.toString();
  }
}
