package com.udibo.oauth2.examples.ownauth;

import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

/** Small helpers for the server-rendered pages. */
final class Web {
  private Web() {}

  /**
   * {@code value} with {@code &}, {@code <}, {@code >}, {@code "} and {@code '} escaped, safe in
   * text and quoted attributes.
   */
  static String escape(@Nullable String value) {
    if (value == null) {
      return "";
    }
    StringBuilder out = new StringBuilder(value.length());
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      switch (c) {
        case '&' -> out.append("&amp;");
        case '<' -> out.append("&lt;");
        case '>' -> out.append("&gt;");
        case '"' -> out.append("&quot;");
        case '\'' -> out.append("&#39;");
        default -> out.append(c);
      }
    }
    return out.toString();
  }

  /** {@code value} percent-encoded for a query parameter. */
  static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }

  /** The first value of {@code name} in a raw query string, decoded. */
  static @Nullable String queryParam(@Nullable String query, String name) {
    if (query == null) {
      return null;
    }
    for (String pair : query.split("&", -1)) {
      int eq = pair.indexOf('=');
      String key = URLDecoder.decode(eq < 0 ? pair : pair.substring(0, eq), StandardCharsets.UTF_8);
      if (key.equals(name)) {
        return eq < 0 ? "" : URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
      }
    }
    return null;
  }

  /** The value of cookie {@code name} in {@code Cookie} header values. */
  static @Nullable String cookie(Iterable<String> headers, String name) {
    for (String header : headers) {
      for (String pair : header.split(";", -1)) {
        int eq = pair.indexOf('=');
        if (eq > 0 && pair.substring(0, eq).trim().equals(name)) {
          return pair.substring(eq + 1).trim();
        }
      }
    }
    return null;
  }

  /** An HTML page. */
  static ResponseEntity<String> page(HttpStatus status, String html) {
    return ResponseEntity.status(status).contentType(MediaType.TEXT_HTML).body(html);
  }

  /** A {@code 302} to {@code location}, with any {@code Set-Cookie} values. */
  static ResponseEntity<String> redirect(String location, String... cookies) {
    ResponseEntity.BodyBuilder response =
        ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, location);
    for (String cookie : cookies) {
      response.header(HttpHeaders.SET_COOKIE, cookie);
    }
    return response.build();
  }

  /** A red error line, or nothing. */
  static String errorLine(@Nullable String error) {
    return error == null ? "" : "<p style=\"color:red\">" + escape(error) + "</p>";
  }
}
