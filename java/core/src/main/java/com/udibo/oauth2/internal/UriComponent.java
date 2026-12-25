package com.udibo.oauth2.internal;

import java.nio.charset.StandardCharsets;

/** Percent-encoding of one URI component. */
public final class UriComponent {
  private static final char[] HEX = "0123456789ABCDEF".toCharArray();

  private UriComponent() {}

  /**
   * Percent-encodes UTF-8 bytes as JavaScript's {@code encodeURIComponent} does.
   *
   * @param value the text
   * @return the encoded text
   */
  public static String encode(String value) {
    StringBuilder out = new StringBuilder(value.length());
    for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
      int c = b & 0xff;
      if ((c >= 'a' && c <= 'z')
          || (c >= 'A' && c <= 'Z')
          || (c >= '0' && c <= '9')
          || "-_.!~*'()".indexOf(c) >= 0) {
        out.append((char) c);
      } else {
        out.append('%').append(HEX[c >> 4]).append(HEX[c & 0xf]);
      }
    }
    return out.toString();
  }
}
