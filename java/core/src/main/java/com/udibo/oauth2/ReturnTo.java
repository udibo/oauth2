package com.udibo.oauth2;

import com.udibo.oauth2.internal.Hosts;
import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/**
 * Open-redirect guards for {@code return_to} values and the sign-in continuation URL built from
 * them. Values are resolved the way a browser's WHATWG URL parser resolves them.
 */
public final class ReturnTo {
  /** The default longest {@code return_to}, in UTF-16 code units. */
  public static final int DEFAULT_MAX_LENGTH = 2048;

  private static final String RESOLUTION_HOST = "safe-return-to.invalid";
  private static final Pattern SCHEME = Pattern.compile("^([A-Za-z][A-Za-z0-9+.-]*):");

  private ReturnTo() {}

  /**
   * {@link #safe(String, String, int)} with the fallback {@code /} and the default length limit.
   *
   * @param value the user-influenced value, or {@code null}
   * @return {@code value} when safe, otherwise {@code /}
   */
  public static String safe(@Nullable String value) {
    return safe(value, "/", DEFAULT_MAX_LENGTH);
  }

  /**
   * {@link #safe(String, String, int)} with the default length limit.
   *
   * @param value the user-influenced value, or {@code null}
   * @param fallback the trusted fallback
   * @return {@code value} when safe, otherwise {@code fallback}
   */
  public static String safe(@Nullable String value, String fallback) {
    return safe(value, fallback, DEFAULT_MAX_LENGTH);
  }

  /**
   * Returns {@code value} only when it is a safe in-app destination: a path that begins with a
   * single {@code /} and still resolves to the current origin. Anything else, including a missing
   * value, collapses to {@code fallback}, which is returned verbatim and must be trusted
   * configuration.
   *
   * <p>It refuses absolute URLs, any value starting with {@code //} or {@code /\}
   * (protocol-relative {@code //evil.com}, and {@code /\evil.com}, which browsers resolve as a
   * host), whatever host it names, any C0 control character or {@code DEL} (browsers strip tab, CR
   * and LF before parsing, so {@code /\t/evil.com} would reach {@code evil.com}), and values longer
   * than {@code maxLength}. Percent-encoded control characters stay on the origin and pass.
   *
   * @param value the user-influenced value, or {@code null}
   * @param fallback the trusted fallback
   * @param maxLength the longest value accepted, in UTF-16 code units; {@link Integer#MAX_VALUE}
   *     accepts any length
   * @return {@code value} when safe, otherwise {@code fallback}
   * @throws IllegalArgumentException when {@code maxLength} is negative
   */
  public static String safe(@Nullable String value, String fallback, int maxLength) {
    Objects.requireNonNull(fallback, "fallback");
    if (maxLength < 0) {
      throw new IllegalArgumentException("maxLength must not be negative");
    }
    if (value == null
        || !value.startsWith("/")
        || value.startsWith("//")
        || value.startsWith("/\\")
        || value.length() > maxLength) {
      return fallback;
    }
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (c <= 0x1f || c == 0x7f) {
        return fallback;
      }
    }
    Resolved resolved = resolve(value);
    if (resolved == null
        || (resolved.host() != null
            && !(resolved.host().equals(RESOLUTION_HOST) && resolved.port().isEmpty()))
        || resolved.path().startsWith("//")) {
      return fallback;
    }
    return value;
  }

  /**
   * {@link #loginContinuation(String, LoginContinuationOptions)} with {@link
   * LoginContinuationOptions#DEFAULTS}.
   *
   * @param returnTo the user-influenced destination, or {@code null}
   * @return the URL to send the browser to
   */
  public static String loginContinuation(@Nullable String returnTo) {
    return loginContinuation(returnTo, LoginContinuationOptions.DEFAULTS);
  }

  /**
   * The URL that starts or resumes sign-in toward {@code returnTo}, for an application that owns
   * its login page.
   *
   * <p>When the safe {@code returnTo} (see {@link #safe(String, String, int)}) is an in-flight
   * authorization URL, its path equal to the authorization endpoint's, it is returned unchanged so
   * the flow resumes. Otherwise the result is {@code {loginPath}?return_to={returnTo}},
   * percent-encoded as JavaScript's {@code encodeURIComponent} does.
   *
   * @param returnTo the user-influenced destination, or {@code null}
   * @param options the trusted configuration
   * @return the URL to send the browser to
   */
  public static String loginContinuation(
      @Nullable String returnTo, LoginContinuationOptions options) {
    String safe = safe(returnTo, options.defaultReturnTo(), options.maxReturnToLength());
    String endpoint = options.authorizeEndpoint();
    if (endpoint != null && !endpoint.isEmpty()) {
      Resolved authorize = resolve(endpoint);
      Resolved target = resolve(safe);
      if (authorize != null && target != null && authorize.path().equals(target.path())) {
        return safe;
      }
    }
    return options.loginPath() + "?return_to=" + encodeUriComponent(safe);
  }

  /** What resolving against {@code http://<host>/} gives: a host only when the value names one. */
  private record Resolved(@Nullable String host, String port, String path) {}

  private static boolean isSlash(char c) {
    return c == '/' || c == '\\';
  }

  /** Resolves a value against an {@code http:} base the WHATWG way; null when the parser fails. */
  private static @Nullable Resolved resolve(String input) {
    String s = strip(input);
    String scheme = "http";
    Matcher m = SCHEME.matcher(s);
    boolean authority = false;
    int start = 0;
    if (m.find()) {
      scheme = m.group(1).toLowerCase(Locale.ROOT);
      start = m.end();
      if (scheme.equals("http") && (start == s.length() || !isSlash(s.charAt(start)))) {
        // A same-scheme value without slashes is relative to the base.
        s = s.substring(start);
        start = 0;
      } else if (defaultPort(scheme) == null) {
        // Not a special scheme: its path is opaque and never matches an http path.
        return null;
      } else {
        authority = true;
      }
    } else if (s.length() >= 2 && isSlash(s.charAt(0)) && isSlash(s.charAt(1))) {
      authority = true;
    }
    if (!authority) {
      if (s.isEmpty() || s.charAt(0) == '?' || s.charAt(0) == '#') {
        return new Resolved(null, "", "/");
      }
      return new Resolved(null, "", path(isSlash(s.charAt(0)) ? s : "/" + s));
    }
    while (start < s.length() && isSlash(s.charAt(start))) {
      start++;
    }
    int end = start;
    while (end < s.length() && "/\\?#".indexOf(s.charAt(end)) < 0) {
      end++;
    }
    String auth = s.substring(start, end);
    auth = auth.substring(auth.lastIndexOf('@') + 1);
    String rawHost = auth;
    String port = "";
    int colon = auth.lastIndexOf(':');
    if (colon >= 0 && auth.indexOf(']', colon) < 0) {
      rawHost = auth.substring(0, colon);
      port = auth.substring(colon + 1);
      if (!port.chars().allMatch(c -> c >= '0' && c <= '9')) {
        return null;
      }
      if (!port.isEmpty()) {
        long n = port.length() > 5 ? Long.MAX_VALUE : Long.parseLong(port);
        if (n > 65535) {
          return null;
        }
        port = Long.toString(n);
      }
    }
    if (port.equals(defaultPort(scheme))) {
      port = "";
    }
    String host = hostname(rawHost);
    if (host == null) {
      return null;
    }
    String rest = s.substring(end);
    boolean hasPath = !rest.isEmpty() && isSlash(rest.charAt(0));
    return new Resolved(host, port, hasPath ? path(rest) : "/");
  }

  private static @Nullable String defaultPort(String scheme) {
    return switch (scheme) {
      case "http", "ws" -> "80";
      case "https", "wss" -> "443";
      case "ftp" -> "21";
      default -> null;
    };
  }

  /** Strips leading and trailing C0 controls and spaces, and removes tab, LF and CR. */
  private static String strip(String input) {
    int from = 0;
    int to = input.length();
    while (from < to && input.charAt(from) <= 0x20) {
      from++;
    }
    while (to > from && input.charAt(to - 1) <= 0x20) {
      to--;
    }
    StringBuilder out = new StringBuilder(to - from);
    for (int i = from; i < to; i++) {
      char c = input.charAt(i);
      if (c != '\t' && c != '\n' && c != '\r') {
        out.append(c);
      }
    }
    return out.toString();
  }

  /** The pathname of a path that begins with a slash, dot segments removed and percent-encoded. */
  private static String path(String value) {
    int cut = value.length();
    for (int i = 0; i < value.length(); i++) {
      if (value.charAt(i) == '?' || value.charAt(i) == '#') {
        cut = i;
        break;
      }
    }
    String rest = value.substring(1, cut);
    List<String> segments = new ArrayList<>();
    int i = 0;
    while (true) {
      int j = i;
      while (j < rest.length() && !isSlash(rest.charAt(j))) {
        j++;
      }
      String segment = rest.substring(i, j);
      boolean last = j == rest.length();
      if (isDoubleDot(segment)) {
        if (!segments.isEmpty()) {
          segments.remove(segments.size() - 1);
        }
        if (last) {
          segments.add("");
        }
      } else if (isSingleDot(segment)) {
        if (last) {
          segments.add("");
        }
      } else {
        segments.add(encodePath(segment));
      }
      if (last) {
        break;
      }
      i = j + 1;
    }
    return "/" + String.join("/", segments);
  }

  private static boolean isSingleDot(String segment) {
    return segment.equals(".") || segment.equalsIgnoreCase("%2e");
  }

  private static boolean isDoubleDot(String segment) {
    String lower = segment.toLowerCase(Locale.ROOT);
    return lower.equals("..")
        || lower.equals(".%2e")
        || lower.equals("%2e.")
        || lower.equals("%2e%2e");
  }

  private static String encodePath(String segment) {
    StringBuilder out = new StringBuilder(segment.length());
    for (byte b : segment.getBytes(StandardCharsets.UTF_8)) {
      int c = b & 0xff;
      if (c <= 0x20 || c >= 0x7f || "\"#<>?`{}".indexOf(c) >= 0) {
        out.append('%').append(HEX[c >> 4]).append(HEX[c & 0xf]);
      } else {
        out.append((char) c);
      }
    }
    return out.toString();
  }

  private static final char[] HEX = "0123456789ABCDEF".toCharArray();

  /** The host as a WHATWG parser's {@code hostname} gives it, or {@code null} when invalid. */
  private static @Nullable String hostname(String raw) {
    if (raw.isEmpty()) {
      return null;
    }
    String decoded = percentDecode(raw);
    if (decoded == null) {
      return null;
    }
    if (decoded.charAt(0) != '[') {
      if (!decoded.chars().allMatch(c -> c < 0x80)) {
        try {
          decoded = IDN.toASCII(decoded, IDN.ALLOW_UNASSIGNED);
        } catch (IllegalArgumentException e) {
          return null;
        }
      }
      decoded = decoded.toLowerCase(Locale.ROOT);
      for (int i = 0; i < decoded.length(); i++) {
        if (" #%/:<>?@[\\]^|".indexOf(decoded.charAt(i)) >= 0 || decoded.charAt(i) < 0x21) {
          return null;
        }
      }
      for (String label : decoded.split("\\.", -1)) {
        // An A-label that does not decode is refused, as UTS 46 processing does.
        if (label.startsWith("xn--") && IDN.toUnicode(label).equalsIgnoreCase(label)) {
          return null;
        }
      }
    }
    return switch (Hosts.parse(decoded)) {
      case Hosts.Literal literal -> literal.address().getHostAddress();
      case Hosts.Name name -> decoded.endsWith(".") ? name.name() + "." : name.name();
      case Hosts.Invalid invalid -> null;
    };
  }

  private static @Nullable String percentDecode(String value) {
    if (value.indexOf('%') < 0) {
      return value;
    }
    byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
    byte[] out = new byte[bytes.length];
    int n = 0;
    for (int i = 0; i < bytes.length; i++) {
      if (bytes[i] == '%'
          && i + 2 < bytes.length
          && Character.digit(bytes[i + 1], 16) >= 0
          && Character.digit(bytes[i + 2], 16) >= 0) {
        out[n++] =
            (byte) ((Character.digit(bytes[i + 1], 16) << 4) | Character.digit(bytes[i + 2], 16));
        i += 2;
      } else {
        out[n++] = bytes[i];
      }
    }
    String decoded = new String(out, 0, n, StandardCharsets.UTF_8);
    return decoded.indexOf('�') >= 0 ? null : decoded;
  }

  /** Percent-encodes UTF-8 bytes as {@code encodeURIComponent} does. */
  static String encodeUriComponent(String value) {
    StringBuilder out = new StringBuilder(value.length());
    for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
      int c = b & 0xff;
      if ((c >= 'a' && c <= 'z')
          || (c >= 'A' && c <= 'Z')
          || (c >= '0' && c <= '9')
          || (c < 0x80 && "-_.!~*'()".indexOf(c) >= 0)) {
        out.append((char) c);
      } else {
        out.append('%').append(HEX[c >> 4]).append(HEX[c & 0xf]);
      }
    }
    return out.toString();
  }
}
