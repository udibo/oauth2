package com.udibo.oauth2.identity.external;

import com.udibo.oauth2.identity.Identifiers;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/** Helpers the connectors share: bounded provider text, callback parsing, the RFC 9207 check. */
final class ExternalShared {
  /** The longest provider-chosen text an error message quotes, in characters. */
  static final int PROVIDER_TEXT_MAX_CHARS = 200;

  /** The deadline on each request a connector sends to a provider. */
  static final Duration PROVIDER_REQUEST_TIMEOUT = Duration.ofSeconds(10);

  /** The most response bytes a connector reads from a provider endpoint. */
  static final int MAX_PROVIDER_RESPONSE_BYTES = 64 * 1024;

  /** The problem a callback with more than one {@code iss} has. */
  static final String DUPLICATE_ISS_PROBLEM =
      "the authorization response carries more than one `iss` (RFC 9207)";

  private ExternalShared() {}

  /**
   * Each run of C0 and C1 control characters becomes one space, the result is trimmed as JavaScript
   * trims, and it is cut at {@link #PROVIDER_TEXT_MAX_CHARS} code points.
   */
  static String sanitizeProviderText(String value) {
    StringBuilder flattened = new StringBuilder(value.length());
    boolean inControl = false;
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (c <= 0x1F || (c >= 0x7F && c <= 0x9F)) {
        if (!inControl) {
          flattened.append(' ');
        }
        inControl = true;
      } else {
        flattened.append(c);
        inControl = false;
      }
    }
    String trimmed = Identifiers.trim(flattened.toString());
    if (trimmed.codePointCount(0, trimmed.length()) > PROVIDER_TEXT_MAX_CHARS) {
      trimmed = trimmed.substring(0, trimmed.offsetByCodePoints(0, PROVIDER_TEXT_MAX_CHARS));
    }
    return trimmed;
  }

  /** Any failure's message, bounded. */
  static String describe(Throwable error) {
    String message = error.getMessage();
    return sanitizeProviderText(message == null ? error.getClass().getSimpleName() : message);
  }

  /**
   * A provider-chosen value for an error message: a string as it is, anything else as JSON, {@code
   * undefined} when absent; bounded.
   */
  static String quoteProviderValue(@Nullable Object value, boolean present) {
    if (!present) {
      return "undefined";
    }
    return sanitizeProviderText(
        value instanceof String text ? text : com.udibo.oauth2.internal.Json.write(value));
  }

  /** Drops one trailing {@code /}. */
  static String stripTrailingSlash(String value) {
    return value.endsWith("/") ? value.substring(0, value.length() - 1) : value;
  }

  /**
   * Refuses a callback whose {@code iss} (RFC 9207 section 2.4) is not exactly {@code issuer}, or
   * is absent while {@code required}. Call it before redeeming the code.
   */
  static void assertAuthorizationResponseIssuer(
      String provider, @Nullable String iss, String issuer, boolean required)
      throws ExternalAuthException {
    String problem;
    if (iss == null) {
      if (!required) {
        return;
      }
      problem =
          "the authorization response is missing `iss`, which the issuer advertises with"
              + " `authorization_response_iss_parameter_supported` (RFC 9207 section 2.4)";
    } else if (iss.equals(issuer)) {
      return;
    } else {
      problem =
          "the authorization response `iss` does not match the issuer the request was sent to"
              + " (RFC 9207 section 2.4)";
    }
    throw new ExternalAuthException(
        provider,
        ExternalAuthErrorCode.INVALID_CALLBACK,
        problem
            + ". The callback did not come from \""
            + issuer
            + "\" — a response from another provider replayed here, or a provider that does not"
            + " send the issuer it advertises. Ask the user to start again.");
  }

  /**
   * The query pairs of a callback: an absolute URL's query, or for anything else the text after the
   * first {@code ?} (or all of it) up to any {@code #}, decoded as {@code URLSearchParams} does.
   */
  static List<Map.Entry<String, String>> callbackParams(String callback) {
    String query;
    if (callback.matches("(?s)[A-Za-z][A-Za-z0-9+.-]*:.*")) {
      int hash = callback.indexOf('#');
      String withoutFragment = hash < 0 ? callback : callback.substring(0, hash);
      int question = withoutFragment.indexOf('?');
      query = question < 0 ? "" : withoutFragment.substring(question + 1);
    } else {
      int question = callback.indexOf('?');
      query = question < 0 ? callback : callback.substring(question + 1);
      int hash = query.indexOf('#');
      if (hash >= 0) {
        query = query.substring(0, hash);
      }
    }
    return formDecode(query);
  }

  /**
   * Decodes {@code application/x-www-form-urlencoded} as the WHATWG URL standard says: pairs in
   * order with repeats, {@code +} as a space, invalid percent sequences kept as written, invalid
   * UTF-8 replaced with U+FFFD.
   */
  static List<Map.Entry<String, String>> formDecode(String body) {
    List<Map.Entry<String, String>> pairs = new ArrayList<>();
    for (String piece : body.split("&", -1)) {
      if (piece.isEmpty()) {
        continue;
      }
      int equals = piece.indexOf('=');
      String name = equals < 0 ? piece : piece.substring(0, equals);
      String value = equals < 0 ? "" : piece.substring(equals + 1);
      pairs.add(Map.entry(decode(name), decode(value)));
    }
    return pairs;
  }

  private static String decode(String text) {
    byte[] in = text.replace('+', ' ').getBytes(StandardCharsets.UTF_8);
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

  private static int hex(byte b) {
    if (b >= '0' && b <= '9') {
      return b - '0';
    }
    if (b >= 'a' && b <= 'f') {
      return b - 'a' + 10;
    }
    if (b >= 'A' && b <= 'F') {
      return b - 'A' + 10;
    }
    return -1;
  }
}
