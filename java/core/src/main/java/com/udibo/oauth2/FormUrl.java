package com.udibo.oauth2;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/** application/x-www-form-urlencoded encoding and decoding, per {@code spec/text.yaml}. */
final class FormUrl {
  private static final byte[] REPLACEMENT = {(byte) 0xEF, (byte) 0xBF, (byte) 0xBD};
  private static final char[] HEX = "0123456789ABCDEF".toCharArray();

  private FormUrl() {}

  /**
   * Decodes a body as the WHATWG URL standard says (rule form-decode): pairs in order with repeats,
   * {@code +} as a space, invalid percent sequences kept as written, invalid UTF-8 replaced with
   * U+FFFD.
   */
  static List<Map.Entry<String, String>> parse(String body) {
    List<Map.Entry<String, String>> pairs = new ArrayList<>();
    for (String piece : body.split("&", -1)) {
      if (piece.isEmpty()) {
        continue;
      }
      int equals = piece.indexOf('=');
      String name = equals < 0 ? piece : piece.substring(0, equals);
      String value = equals < 0 ? "" : piece.substring(equals + 1);
      pairs.add(Map.entry(decodeLenient(name), decodeLenient(value)));
    }
    return pairs;
  }

  private static String decodeLenient(String text) {
    byte[] in = utf8(text.replace('+', ' '));
    ByteArrayOutputStream out = new ByteArrayOutputStream(in.length);
    for (int i = 0; i < in.length; i++) {
      int high = i + 2 < in.length && in[i] == '%' ? hex(in[i + 1]) : -1;
      int low = high < 0 ? -1 : hex(in[i + 2]);
      if (low >= 0) {
        out.write((high << 4) | low);
        i += 2;
      } else {
        out.write(in[i]);
      }
    }
    return new String(out.toByteArray(), StandardCharsets.UTF_8);
  }

  /**
   * Decodes one component the way basic-credentials needs: {@code +} is a space and percent
   * sequences are UTF-8. Returns {@code null} when any percent sequence or its UTF-8 is invalid, so
   * the caller keeps the part as received.
   */
  static @Nullable String decodeStrict(String text) {
    String spaced = text.replace('+', ' ');
    StringBuilder out = new StringBuilder(spaced.length());
    ByteArrayOutputStream run = new ByteArrayOutputStream();
    int i = 0;
    while (i < spaced.length()) {
      if (spaced.charAt(i) != '%') {
        out.append(spaced.charAt(i++));
        continue;
      }
      run.reset();
      while (i < spaced.length() && spaced.charAt(i) == '%') {
        int high = i + 2 < spaced.length() ? hex(spaced.charAt(i + 1)) : -1;
        int low = high < 0 ? -1 : hex(spaced.charAt(i + 2));
        if (low < 0) {
          return null;
        }
        run.write((high << 4) | low);
        i += 3;
      }
      try {
        out.append(
            StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(run.toByteArray())));
      } catch (CharacterCodingException e) {
        return null;
      }
    }
    return out.toString();
  }

  /**
   * Encodes one component for basic-credentials: UTF-8 bytes, letters, digits and {@code -_.*}
   * kept, a space as {@code +}, everything else percent-encoded.
   *
   * @throws IllegalArgumentException when the text holds a lone surrogate
   */
  static String encode(String text) {
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (Character.isHighSurrogate(c)
          && i + 1 < text.length()
          && Character.isLowSurrogate(text.charAt(i + 1))) {
        i++;
      } else if (Character.isSurrogate(c)) {
        throw new IllegalArgumentException("text holds a lone surrogate");
      }
    }
    StringBuilder out = new StringBuilder(text.length());
    for (byte b : text.getBytes(StandardCharsets.UTF_8)) {
      int c = b & 0xFF;
      if ((c >= 'a' && c <= 'z')
          || (c >= 'A' && c <= 'Z')
          || (c >= '0' && c <= '9')
          || c == '-'
          || c == '_'
          || c == '.'
          || c == '*') {
        out.append((char) c);
      } else if (c == ' ') {
        out.append('+');
      } else {
        out.append('%').append(HEX[c >> 4]).append(HEX[c & 0xF]);
      }
    }
    return out.toString();
  }

  private static byte[] utf8(String text) {
    try {
      ByteBuffer buffer =
          StandardCharsets.UTF_8
              .newEncoder()
              .onMalformedInput(CodingErrorAction.REPLACE)
              .replaceWith(REPLACEMENT)
              .encode(CharBuffer.wrap(text));
      byte[] bytes = new byte[buffer.remaining()];
      buffer.get(bytes);
      return bytes;
    } catch (CharacterCodingException e) {
      throw new IllegalStateException("REPLACE never reports", e);
    }
  }

  private static int hex(int c) {
    if (c >= '0' && c <= '9') {
      return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
      return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
      return c - 'A' + 10;
    }
    return -1;
  }
}
