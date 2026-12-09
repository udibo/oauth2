package com.udibo.oauth2.identity;

/** RFC 4648 base32, as the TypeScript port's encoder and decoder behave. */
final class Base32 {
  private static final char[] ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".toCharArray();

  private Base32() {}

  static String encode(byte[] bytes) {
    StringBuilder out = new StringBuilder((bytes.length + 4) / 5 * 8);
    int buffer = 0;
    int bits = 0;
    for (byte b : bytes) {
      buffer = (buffer << 8) | (b & 0xff);
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        out.append(ALPHABET[(buffer >>> bits) & 31]);
      }
    }
    if (bits > 0) {
      out.append(ALPHABET[(buffer << (5 - bits)) & 31]);
    }
    while (out.length() % 8 != 0) {
      out.append('=');
    }
    return out.toString();
  }

  /**
   * Decodes base32 whose length, padding included, is a multiple of 8.
   *
   * @throws IllegalArgumentException on another length, a character outside the alphabet or a
   *     length no encoding produces
   */
  static byte[] decode(String input) {
    if (input.length() % 8 != 0) {
      throw new IllegalArgumentException(
          "Invalid base32 string: length (" + input.length() + ") must be a multiple of 8");
    }
    String text = input;
    for (int x = Math.max(0, text.length() - 6); x < text.length(); x++) {
      if (text.charAt(x) == '=') {
        for (int y = x + 1; y < text.length(); y++) {
          if (text.charAt(y) != '=') {
            throw new IllegalArgumentException(
                "Cannot decode input as base32: Invalid character (" + text.charAt(y) + ")");
          }
        }
        text = text.substring(0, x);
        break;
      }
    }
    int remainder = text.length() % 8;
    if (remainder == 1 || remainder == 3 || remainder == 6) {
      throw new IllegalArgumentException(
          "Cannot decode input as base32: Length ("
              + text.length()
              + "), excluding padding, must not have a remainder of 1, 3, 6 when divided by 8");
    }
    byte[] out = new byte[text.length() * 5 / 8];
    int buffer = 0;
    int bits = 0;
    int index = 0;
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      int value;
      if (c >= 'A' && c <= 'Z') {
        value = c - 'A';
      } else if (c >= '2' && c <= '7') {
        value = c - '2' + 26;
      } else {
        throw new IllegalArgumentException(
            "Cannot decode input as base32: Invalid character (" + c + ")");
      }
      buffer = (buffer << 5) | value;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        out[index++] = (byte) (buffer >>> bits);
      }
    }
    return out;
  }
}
