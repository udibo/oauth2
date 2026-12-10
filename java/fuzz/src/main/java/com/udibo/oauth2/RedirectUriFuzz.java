package com.udibo.oauth2;

import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Fuzzes redirect URI pattern checks and matching, and return-to paths: a matched URI is the
 * registered loopback URI with at most a canonical port (patterns are inert without a public suffix
 * list), and a return-to path is always same-origin.
 */
public final class RedirectUriFuzz {
  private static final List<String> REGISTERED =
      List.of("https://*.app.example.com/callback", "http://127.0.0.1/callback");

  private RedirectUriFuzz() {}

  /**
   * One input.
   *
   * @param input the candidate, as UTF-8
   */
  public static void fuzzerTestOneInput(byte[] input) {
    String candidate = new String(input, StandardCharsets.UTF_8);
    RedirectUris.checkPattern(candidate, null);
    String entry = RedirectUris.match(REGISTERED, candidate, null);
    if (entry != null) {
      Fuzz.check(entry.equals(REGISTERED.get(1)), "a pattern matched without a suffix list");
      // RFC 8252 §7.3 as every port reads it: the registration's text with at most a canonical
      // port (1 to 65535) after the host, nothing else changed.
      Fuzz.check(candidate.startsWith("http://127.0.0.1"), "matched: " + candidate);
      String rest = candidate.substring("http://127.0.0.1".length());
      Fuzz.check(
          rest.matches("(:[1-9][0-9]{0,4})?/callback")
              && (rest.equals("/callback")
                  || Integer.parseInt(rest.substring(1, rest.indexOf('/'))) <= 65535),
          "matched: " + candidate);
    }
    String target = ReturnTo.safe(candidate, "/");
    Fuzz.check(target.startsWith("/"), "return-to is not a path: " + target);
    // Every port refuses a value starting with // or /\ before resolving it.
    boolean protocolRelative =
        target.length() > 1 && (target.charAt(1) == '/' || target.charAt(1) == '\\');
    Fuzz.check(!protocolRelative, "return-to leaves: " + target);
  }
}
