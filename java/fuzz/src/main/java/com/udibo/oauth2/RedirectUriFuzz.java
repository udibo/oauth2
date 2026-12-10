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
      // The host as a WHATWG parser reads it: percent-decoded, so 127.0%2e1 and 127.0.0.01 are
      // both 127.0.0.1, as in TypeScript.
      String host =
          java.net.URLDecoder.decode(
              url.getRawAuthority().replaceFirst(":[0-9]*$", "").replace("+", "%2B"),
              StandardCharsets.UTF_8);
      Fuzz.check(
          Hosts.parse(host) instanceof Hosts.Literal literal
              && literal.address().getHostAddress().equals("127.0.0.1"),
          "matched host: " + candidate);
      Fuzz.check("/callback".equals(url.getRawPath()), "matched path: " + candidate);
    }
    String target = ReturnTo.safe(candidate, "/");
    Fuzz.check(target.startsWith("/"), "return-to is not a path: " + target);
    // Like TypeScript, a value naming the resolution origin itself (//safe-return-to.invalid/...)
    // passes; .invalid never resolves (RFC 6761), and Rust and Go refuse it. Nothing else may
    // start with a second slash.
    boolean protocolRelative =
        target.length() > 1 && (target.charAt(1) == '/' || target.charAt(1) == '\\');
    Fuzz.check(!protocolRelative || namesResolutionHost(target), "return-to leaves: " + target);
  }

  /** Whether a protocol-relative value's authority is the resolution host, read the WHATWG way. */
  private static boolean namesResolutionHost(String value) {
    int start = 0;
    while (start < value.length() && (value.charAt(start) == '/' || value.charAt(start) == '\\')) {
      start++;
    }
    int end = start;
    while (end < value.length() && "/\\?#".indexOf(value.charAt(end)) < 0) {
      end++;
    }
    String host = value.substring(start, end);
    host = host.substring(host.lastIndexOf('@') + 1).replaceFirst(":(80)?$", "");
    host = java.net.URLDecoder.decode(host.replace("+", "%2B"), StandardCharsets.UTF_8);
    return Hosts.parse(host) instanceof Hosts.Name name
        && name.name().equals("safe-return-to.invalid");
  }
}
