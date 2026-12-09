package com.udibo.oauth2.bff;

import com.udibo.oauth2.http.HttpHeaders;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * A request's cookies and the {@code Set-Cookie} headers written while the request is handled. A
 * store bound to one request reads and writes through it; the BFF copies {@link
 * #setCookieHeaders()} onto the response.
 *
 * <p>Reads see the request's cookies only, never ones set during the request. Several {@code
 * Cookie} headers are joined with {@code ; }, as HTTP/2 lets a client split them. Cookie headers
 * are read as bytes (each character up to U+00FF one byte), as servlet containers hand them over.
 */
public final class CookieJar {
  /** The longest {@code Max-Age} browsers honor (RFC 6265bis): 400 days. */
  public static final Duration MAX_COOKIE_AGE = Duration.ofDays(400);

  private final String header;
  private final ReentrantLock lock = new ReentrantLock();
  private final List<String> set = new ArrayList<>();

  private CookieJar(String header) {
    this.header = header;
  }

  /**
   * A jar over the {@code Cookie} headers in {@code headers}.
   *
   * @param headers the request headers
   * @return the jar
   */
  public static CookieJar fromHeaders(HttpHeaders headers) {
    return new CookieJar(String.join("; ", headers.all("cookie")));
  }

  /**
   * The value of the first {@code name} cookie that is well formed, percent-decoded where it
   * decodes. Surrounding double quotes are dropped; a value with characters a cookie value cannot
   * hold is skipped in favor of a later cookie of the same name.
   *
   * @param name the cookie name
   * @return the value, or {@code null}
   */
  public @Nullable String get(String name) {
    for (String pair : header.split(";", -1)) {
      int equals = pair.indexOf('=');
      if (equals < 0) {
        continue;
      }
      String cookieName = trim(pair.substring(0, equals));
      if (!cookieName.equals(name)
          || cookieName.isEmpty()
          || !cookieName.chars().allMatch(CookieJar::isRelaxedNameChar)) {
        continue;
      }
      String value = trim(pair.substring(equals + 1));
      if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
        value = value.substring(1, value.length() - 1);
      }
      if (value.chars().allMatch(CookieJar::isValueChar)) {
        return percentDecodeLossless(value);
      }
    }
    return null;
  }

  /**
   * Appends a {@code Set-Cookie} for {@code name=value} with {@code attributes} and {@code maxAge}
   * (rounded up to whole seconds and capped at {@link #MAX_COOKIE_AGE}); the value is
   * percent-encoded as JavaScript's {@code encodeURIComponent} does.
   */
  void set(String name, String value, CookieAttributes attributes, @Nullable Duration maxAge) {
    StringBuilder cookie = new StringBuilder(name).append('=').append(encodeUriComponent(value));
    if (maxAge != null) {
      Duration capped = maxAge.compareTo(MAX_COOKIE_AGE) > 0 ? MAX_COOKIE_AGE : maxAge;
      long seconds = Math.max(0, capped.getSeconds()) + (capped.getNano() > 0 ? 1 : 0);
      cookie.append("; Max-Age=").append(seconds);
    }
    if (attributes.domain() != null) {
      cookie.append("; Domain=").append(attributes.domain());
    }
    cookie.append("; Path=").append(attributes.path());
    if (attributes.httpOnly()) {
      cookie.append("; HttpOnly");
    }
    if (attributes.secure()) {
      cookie.append("; Secure");
    }
    cookie.append("; SameSite=").append(attributes.sameSite().value());
    lock.lock();
    try {
      set.add(cookie.toString());
    } finally {
      lock.unlock();
    }
  }

  /** Appends a {@code Set-Cookie} that deletes {@code name}: an empty value with Max-Age=0. */
  void delete(String name, CookieAttributes attributes) {
    set(name, "", attributes, Duration.ZERO);
  }

  /**
   * The {@code Set-Cookie} header values written so far, in order.
   *
   * @return the header values
   */
  public List<String> setCookieHeaders() {
    lock.lock();
    try {
      return List.copyOf(set);
    } finally {
      lock.unlock();
    }
  }

  /**
   * A summary that names no cookie value.
   *
   * @return the summary
   */
  @Override
  public String toString() {
    return "CookieJar[set=" + setCookieHeaders().size() + "]";
  }

  private static String trim(String value) {
    int start = 0;
    int end = value.length();
    while (start < end && (value.charAt(start) == ' ' || value.charAt(start) == '\t')) {
      start++;
    }
    while (end > start && (value.charAt(end - 1) == ' ' || value.charAt(end - 1) == '\t')) {
      end--;
    }
    return value.substring(start, end);
  }

  private static boolean isRelaxedNameChar(int c) {
    return c == '!'
        || (c >= '#' && c <= ':')
        || c == '<'
        || (c >= '>' && c <= '[')
        || (c >= ']' && c <= '~');
  }

  private static boolean isValueChar(int c) {
    return c == ' '
        || c == '!'
        || (c >= '#' && c <= ':')
        || (c >= '<' && c <= '[')
        || (c >= ']' && c <= '~');
  }

  static String encodeUriComponent(String value) {
    StringBuilder out = new StringBuilder(value.length());
    for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
      int c = b & 0xff;
      if ((c >= 'a' && c <= 'z')
          || (c >= 'A' && c <= 'Z')
          || (c >= '0' && c <= '9')
          || "-_.!~*'()".indexOf(c) >= 0) {
        out.append((char) c);
      } else {
        out.append('%')
            .append(Character.toUpperCase(Character.forDigit(c >> 4, 16)))
            .append(Character.toUpperCase(Character.forDigit(c & 0xf, 16)));
      }
    }
    return out.toString();
  }

  private static int hex(char c) {
    return Character.digit(c, 16);
  }

  /**
   * Decodes {@code %XX} escapes. When the whole value does not decode to UTF-8, each run of escapes
   * is decoded on its own, and a run that still does not decode is kept as written, as Hono's
   * {@code tryDecodeURIComponent} does. The value holds only ASCII here.
   */
  static String percentDecodeLossless(String value) {
    if (value.indexOf('%') < 0) {
      return value;
    }
    String whole = decodeEscapes(value);
    if (whole != null) {
      return whole;
    }
    StringBuilder out = new StringBuilder(value.length());
    int index = 0;
    while (index < value.length()) {
      int runEnd = escapeRunEnd(value, index);
      if (runEnd > index) {
        String run = value.substring(index, runEnd);
        String decoded = decodeEscapes(run);
        out.append(decoded == null ? run : decoded);
        index = runEnd;
      } else {
        int next = value.indexOf('%', index + 1);
        if (next < 0) {
          next = value.length();
        }
        out.append(value, index, next);
        index = next;
      }
    }
    return out.toString();
  }

  private static int escapeRunEnd(String value, int start) {
    int index = start;
    while (index + 2 < value.length()
        && value.charAt(index) == '%'
        && hex(value.charAt(index + 1)) >= 0
        && hex(value.charAt(index + 2)) >= 0) {
      index += 3;
    }
    return index;
  }

  private static @Nullable String decodeEscapes(String value) {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream(value.length());
    int i = 0;
    while (i < value.length()) {
      char c = value.charAt(i);
      if (c == '%') {
        if (i + 2 >= value.length()
            || hex(value.charAt(i + 1)) < 0
            || hex(value.charAt(i + 2)) < 0) {
          return null;
        }
        bytes.write(hex(value.charAt(i + 1)) << 4 | hex(value.charAt(i + 2)));
        i += 3;
      } else {
        bytes.write(c);
        i++;
      }
    }
    try {
      return StandardCharsets.UTF_8
          .newDecoder()
          .onMalformedInput(CodingErrorAction.REPORT)
          .onUnmappableCharacter(CodingErrorAction.REPORT)
          .decode(ByteBuffer.wrap(bytes.toByteArray()))
          .toString();
    } catch (CharacterCodingException e) {
      return null;
    }
  }
}
