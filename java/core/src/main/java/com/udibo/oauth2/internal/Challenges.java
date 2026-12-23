package com.udibo.oauth2.internal;

import java.util.List;
import java.util.Locale;

/** Reads {@code WWW-Authenticate} challenges, splitting only outside quoted strings. */
public final class Challenges {
  private Challenges() {}

  /**
   * Whether a challenge for {@code scheme} carries {@code error="code"}.
   *
   * @param headers the {@code WWW-Authenticate} header values
   * @param scheme the authentication scheme, matched without regard to case
   * @param code the error code, matched exactly
   * @return whether one does
   */
  public static boolean reportsError(List<String> headers, String scheme, String code) {
    for (String header : headers) {
      String line = header;
      boolean active = false;
      while (!line.isEmpty()) {
        int n = 0;
        boolean quoted = false;
        boolean escaped = false;
        for (; n < line.length(); n++) {
          char c = line.charAt(n);
          if (escaped) {
            escaped = false;
            continue;
          }
          if (quoted && c == '\\') {
            escaped = true;
            continue;
          }
          if (c == '"') {
            quoted = !quoted;
          }
          if (c == ',' && !quoted) {
            break;
          }
        }
        if (quoted) {
          break;
        }
        String field = line.substring(0, n).strip();
        line = n == line.length() ? "" : line.substring(n + 1);
        int i = indexOfAny(field, " \t=");
        if (i < 0) {
          active = false;
          continue;
        }
        String name = field.substring(0, i);
        String rest = field.substring(i).strip();
        if (!rest.startsWith("=")) {
          active = name.equalsIgnoreCase(scheme);
          field = rest;
        }
        int equals = field.indexOf('=');
        if (equals >= 0
            && active
            && field.substring(0, equals).strip().toLowerCase(Locale.ROOT).equals("error")) {
          String value = field.substring(equals + 1).strip();
          if (value.equals(code) || value.equals("\"" + code + "\"")) {
            return true;
          }
        }
      }
    }
    return false;
  }

  private static int indexOfAny(String text, String chars) {
    for (int i = 0; i < text.length(); i++) {
      if (chars.indexOf(text.charAt(i)) >= 0) {
        return i;
      }
    }
    return -1;
  }
}
