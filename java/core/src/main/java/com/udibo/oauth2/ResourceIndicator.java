package com.udibo.oauth2;

/**
 * The syntax of a single RFC 8707 resource indicator: one absolute URI without a fragment, kept
 * exactly as spelled ({@code conformance/vectors/resource-indicator.json}).
 *
 * <p>Everything except a bracketed host is checked as RFC 3986 syntax, not by a URL library: a port
 * must be digits and its range is not checked, and the scheme and host keep their case. A bracketed
 * host is a valid IPv6 literal as the WHATWG URL parser reads it, with no tab, line feed, carriage
 * return or zone identifier, or an RFC 3986 IPvFuture literal. Repeated {@code resource} parameters
 * and matching against the server's resource policy are the authorization server's job.
 *
 * {@snippet :
 * String resource = ResourceIndicator.parse("https://api.example.com/inventory");
 * }
 */
public final class ResourceIndicator {
  private ResourceIndicator() {}

  /**
   * Returns {@code value} unchanged when it is a valid resource indicator.
   *
   * @param value the {@code resource} parameter
   * @return the value, as spelled
   * @throws OAuth2Exception {@code invalid_target} when it is not valid
   */
  public static String parse(String value) {
    if (!isValid(value)) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_TARGET, "invalid resource indicator");
    }
    return value;
  }

  /**
   * Whether {@code value} is a valid resource indicator.
   *
   * @param value the {@code resource} parameter
   * @return whether it is one absolute URI without a fragment
   */
  public static boolean isValid(String value) {
    int colon = value.indexOf(':');
    if (colon <= 0 || !isScheme(value.substring(0, colon))) {
      return false;
    }
    String body = value.substring(colon + 1);
    int question = body.indexOf('?');
    String path = question < 0 ? body : body.substring(0, question);
    String query = question < 0 ? "" : body.substring(question + 1);
    if (path.startsWith("//")) {
      String rest = path.substring(2);
      int slash = rest.indexOf('/');
      String authority = slash < 0 ? rest : rest.substring(0, slash);
      if (!isAuthority(authority)) {
        return false;
      }
      path = slash < 0 ? "" : rest.substring(slash + 1);
    }
    return matches(path, ":@/") && matches(query, ":@/?");
  }

  private static boolean isScheme(String scheme) {
    if (!isAlpha(scheme.charAt(0))) {
      return false;
    }
    for (int i = 1; i < scheme.length(); i++) {
      char c = scheme.charAt(i);
      if (!isAlpha(c) && !isDigit(c) && c != '+' && c != '.' && c != '-') {
        return false;
      }
    }
    return true;
  }

  private static boolean isAuthority(String authority) {
    String host = authority;
    int at = authority.indexOf('@');
    if (at >= 0) {
      if (!matches(authority.substring(0, at), ":")) {
        return false;
      }
      host = authority.substring(at + 1);
    }
    if (!host.startsWith("[")) {
      int portColon = host.indexOf(':');
      String name = portColon < 0 ? host : host.substring(0, portColon);
      return matches(name, "") && (portColon < 0 || isPort(host.substring(portColon)));
    }
    int close = host.indexOf(']');
    if (close < 0) {
      return false;
    }
    String literal = host.substring(1, close);
    String port = host.substring(close + 1);
    return (port.isEmpty() || isPort(port)) && (isIpvFuture(literal) || isIpv6(literal));
  }

  /** {@code :} followed by zero or more digits. */
  private static boolean isPort(String port) {
    if (port.charAt(0) != ':') {
      return false;
    }
    for (int i = 1; i < port.length(); i++) {
      if (!isDigit(port.charAt(i))) {
        return false;
      }
    }
    return true;
  }

  /** {@code v} hex-digits {@code .} one or more unreserved, sub-delims or {@code :}. */
  private static boolean isIpvFuture(String literal) {
    if (literal.isEmpty() || (literal.charAt(0) != 'v' && literal.charAt(0) != 'V')) {
      return false;
    }
    int i = 1;
    while (i < literal.length() && hex(literal.charAt(i)) >= 0) {
      i++;
    }
    if (i == 1 || i >= literal.length() - 1 || literal.charAt(i) != '.') {
      return false;
    }
    for (int j = i + 1; j < literal.length(); j++) {
      char c = literal.charAt(j);
      if (!isUnreservedOrSubDelim(c) && c != ':') {
        return false;
      }
    }
    return true;
  }

  /** The WHATWG URL standard's IPv6 parser, reporting success only. */
  static boolean isIpv6(String input) {
    int length = input.length();
    int pointer = 0;
    int pieceIndex = 0;
    int compress = -1;
    if (pointer < length && input.charAt(pointer) == ':') {
      if (pointer + 1 >= length || input.charAt(pointer + 1) != ':') {
        return false;
      }
      pointer += 2;
      pieceIndex++;
      compress = pieceIndex;
    }
    while (pointer < length) {
      if (pieceIndex == 8) {
        return false;
      }
      if (input.charAt(pointer) == ':') {
        if (compress >= 0) {
          return false;
        }
        pointer++;
        pieceIndex++;
        compress = pieceIndex;
        continue;
      }
      int digits = 0;
      while (digits < 4 && pointer < length && hex(input.charAt(pointer)) >= 0) {
        pointer++;
        digits++;
      }
      if (pointer < length && input.charAt(pointer) == '.') {
        if (digits == 0) {
          return false;
        }
        pointer -= digits;
        if (pieceIndex > 6) {
          return false;
        }
        int numbersSeen = 0;
        while (pointer < length) {
          if (numbersSeen > 0) {
            if (input.charAt(pointer) == '.' && numbersSeen < 4) {
              pointer++;
            } else {
              return false;
            }
          }
          if (pointer >= length || !isDigit(input.charAt(pointer))) {
            return false;
          }
          int piece = -1;
          while (pointer < length && isDigit(input.charAt(pointer))) {
            int number = input.charAt(pointer) - '0';
            if (piece < 0) {
              piece = number;
            } else if (piece == 0) {
              return false;
            } else {
              piece = piece * 10 + number;
            }
            if (piece > 255) {
              return false;
            }
            pointer++;
          }
          numbersSeen++;
          if (numbersSeen == 2 || numbersSeen == 4) {
            pieceIndex++;
          }
        }
        return numbersSeen == 4 && (compress >= 0 || pieceIndex == 8);
      } else if (pointer < length && input.charAt(pointer) == ':') {
        pointer++;
        if (pointer >= length) {
          return false;
        }
      } else if (pointer < length) {
        return false;
      }
      pieceIndex++;
    }
    return compress >= 0 || pieceIndex == 8;
  }

  /** Unreserved, sub-delims, percent escapes and the {@code extra} characters. */
  private static boolean matches(String text, String extra) {
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (c == '%') {
        if (i + 2 >= text.length() || hex(text.charAt(i + 1)) < 0 || hex(text.charAt(i + 2)) < 0) {
          return false;
        }
        i += 2;
      } else if (!isUnreservedOrSubDelim(c) && extra.indexOf(c) < 0) {
        return false;
      }
    }
    return true;
  }

  private static boolean isUnreservedOrSubDelim(char c) {
    return isAlpha(c) || isDigit(c) || "-._~!$&'()*+,;=".indexOf(c) >= 0;
  }

  private static boolean isAlpha(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
  }

  private static boolean isDigit(char c) {
    return c >= '0' && c <= '9';
  }

  private static int hex(char c) {
    if (isDigit(c)) {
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
