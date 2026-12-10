package com.udibo.oauth2;

import com.udibo.oauth2.internal.Hosts;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Fuzzes redirect URI pattern checks and matching, and return-to paths: a matched URI stays on the
 * registered loopback host and path (patterns are inert without a public suffix list), and a
 * return-to path is always same-origin.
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
      URI url = URI.create(candidate);
      Fuzz.check("http".equalsIgnoreCase(url.getScheme()), "matched scheme: " + candidate);
      // The host as a WHATWG parser reads it: after any userinfo (an empty one, as in
      // http://@127.0.0.1/, matches as TypeScript's does) and percent-decoded, so 127.0%2e1 and
      // 127.0.0.01 are both 127.0.0.1, as in TypeScript.
      String authority = url.getRawAuthority();
      String host =
          java.net.URLDecoder.decode(
              authority
                  .substring(authority.lastIndexOf('@') + 1)
                  .replaceFirst(":[0-9]*$", "")
                  .replace("+", "%2B"),
              StandardCharsets.UTF_8);
      Fuzz.check(
          Hosts.parse(host) instanceof Hosts.Literal literal
              && literal.address().getHostAddress().equals("127.0.0.1"),
          "matched host: " + candidate);
      Fuzz.check("/callback".equals(url.getRawPath()), "matched path: " + candidate);
    }
    String target = ReturnTo.safe(candidate, "/");
    Fuzz.check(target.startsWith("/"), "return-to is not a path: " + target);
    // Every port refuses a value starting with // or /\ before resolving it.
    boolean protocolRelative =
        target.length() > 1 && (target.charAt(1) == '/' || target.charAt(1) == '\\');
    Fuzz.check(!protocolRelative, "return-to leaves: " + target);
  }
}
