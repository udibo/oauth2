package com.udibo.oauth2.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * Encoding, randomness, hashing and comparison helpers shared by the library and available to
 * applications.
 *
 * {@snippet :
 * String token = Crypto.randomToken(); // 43 base64url characters
 * byte[] bytes = Crypto.base64urlDecode(token); // 32 bytes
 * }
 */
public final class Crypto {
  private static final char[] BASE64URL =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".toCharArray();
  private static final SecureRandom RANDOM = new SecureRandom();

  private Crypto() {}

  /**
   * Encodes bytes as base64url without padding (RFC 4648 section 5).
   *
   * @param bytes the bytes
   * @return the encoded text
   */
  public static String base64urlEncode(byte[] bytes) {
    StringBuilder out = new StringBuilder((bytes.length * 4 + 2) / 3);
    int buffer = 0;
    int bits = 0;
    for (byte b : bytes) {
      buffer = ((buffer << 8) | (b & 0xFF)) & 0xFFFF;
      bits += 8;
      while (bits >= 6) {
        bits -= 6;
        out.append(BASE64URL[(buffer >> bits) & 0x3F]);
      }
    }
    if (bits > 0) {
      out.append(BASE64URL[(buffer << (6 - bits)) & 0x3F]);
    }
    return out.toString();
  }

  /**
   * Decodes base64url. Padding in the last two characters is optional and leftover bits are
   * ignored, as the TypeScript library decodes.
   *
   * @param value the encoded text
   * @return the bytes
   * @throws IllegalArgumentException when the text has a character outside the base64url alphabet
   *     or a length that leaves one character over
   */
  public static byte[] base64urlDecode(String value) {
    String text = value;
    for (int x = Math.max(0, text.length() - 2); x < text.length(); x++) {
      if (text.charAt(x) == '=') {
        for (int y = x + 1; y < text.length(); y++) {
          if (text.charAt(y) != '=') {
            throw new IllegalArgumentException("invalid base64url character");
          }
        }
        text = text.substring(0, x);
        break;
      }
    }
    if (text.length() % 4 == 1) {
      throw new IllegalArgumentException("invalid base64url length");
    }
    byte[] out = new byte[text.length() * 6 / 8];
    int buffer = 0;
    int bits = 0;
    int index = 0;
    for (int i = 0; i < text.length(); i++) {
      int sextet = sextet(text.charAt(i));
      if (sextet < 0) {
        throw new IllegalArgumentException("invalid base64url character");
      }
      buffer = ((buffer << 6) | sextet) & 0xFFFF;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out[index++] = (byte) (buffer >> bits);
      }
    }
    return out;
  }

  private static int sextet(char c) {
    if (c >= 'A' && c <= 'Z') {
      return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
      return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
      return c - '0' + 52;
    }
    if (c == '-') {
      return 62;
    }
    return c == '_' ? 63 : -1;
  }

  /**
   * A random token: 32 random bytes as base64url.
   *
   * @return the token
   */
  public static String randomToken() {
    return randomToken(32);
  }

  /**
   * A random token of {@code bytes} random bytes as base64url.
   *
   * @param bytes the number of random bytes
   * @return the token
   * @throws IllegalArgumentException when {@code bytes} is less than 1
   */
  public static String randomToken(int bytes) {
    if (bytes < 1) {
      throw new IllegalArgumentException("a random token needs at least one byte");
    }
    byte[] random = new byte[bytes];
    RANDOM.nextBytes(random);
    return base64urlEncode(random);
  }

  /**
   * Compares two strings' UTF-8 bytes in constant time for a given length.
   *
   * @param a one string
   * @param b the other
   * @return whether they are equal
   */
  public static boolean timingSafeEqual(String a, String b) {
    return MessageDigest.isEqual(
        a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
  }

  /**
   * The SHA-256 of a string's UTF-8 bytes, as lowercase hex.
   *
   * @param value the string
   * @return 64 hex characters
   */
  public static String sha256Hex(String value) {
    return HexFormat.of().formatHex(sha256(value.getBytes(StandardCharsets.UTF_8)));
  }

  static byte[] sha256(byte[] bytes) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(bytes);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("every Java platform has SHA-256", e);
    }
  }
}
