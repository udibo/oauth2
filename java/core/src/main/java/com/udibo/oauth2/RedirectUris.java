package com.udibo.oauth2;

import com.udibo.oauth2.internal.Hosts;
import java.net.IDN;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/**
 * Redirect URI matching for the authorization server.
 *
 * <p>RFC 6749 §3.1.2.3 and the OAuth 2.0 Security BCP require {@code redirect_uri} to be compared
 * against a pre-registered value by exact string match, and that is what {@link #match} does for
 * every ordinary registration. A registration may instead be a <strong>pattern</strong>: a single
 * {@code *} in the leftmost host label, which lets one registration cover the per-deploy hostnames
 * a preview environment produces.
 *
 * <p>Patterns are deliberately narrow, because a wildcard that reaches beyond the registrant's own
 * namespace hands authorization codes to whoever can obtain a neighbouring host. {@link
 * #checkPattern} enforces the rules, and {@link #match} refuses to match a pattern that breaks any
 * of them, so an invalid pattern in storage is inert rather than dangerous. The narrowest rule,
 * that the domain under the wildcard is one registrant's, is decided by the Public Suffix List,
 * injected as an {@link IsPublicSuffix}; without one every pattern is refused.
 *
 * <p>A registration whose host is a loopback IP literal ({@code 127.0.0.1} or {@code [::1]}) is the
 * one other departure from exact matching: RFC 8252 §7.3 requires any port at request time. Only
 * the port is relaxed, and only for the IP literals written {@code 127.0.0.1} or {@code [::1]}; the
 * rest of the text must be byte-equal, so another spelling of the host or any userinfo never
 * matches, and the port must be canonical decimal 1 to 65535. {@code localhost} keeps exact
 * matching (RFC 8252 §8.3).
 */
public final class RedirectUris {
  private RedirectUris() {}

  /**
   * Decides whether a domain is a public suffix: something names are registered under rather than a
   * registrable domain someone owns. It is called on the authorize path, so it must not perform
   * I/O.
   */
  @FunctionalInterface
  public interface IsPublicSuffix {
    /**
     * Whether the whole domain is a public suffix.
     *
     * @param domain a hostname, lower-cased and punycode encoded when it comes from a parsed URL
     * @return {@code true} when the domain is a public suffix
     */
    boolean isPublicSuffix(String domain);
  }

  /** The registration rule a redirect URI pattern broke. */
  public enum PatternRule {
    /** The pattern is not a parseable absolute URL. */
    SYNTAX("syntax"),
    /** Patterns are {@code https} only. */
    SCHEME("scheme"),
    /** A pattern holds exactly one {@code *}. */
    WILDCARD_COUNT("wildcard-count"),
    /** The {@code *} must sit in the leftmost host label. */
    WILDCARD_PLACEMENT("wildcard-placement"),
    /** The domain under the wildcard is too broad to be provably the registrant's. */
    PARENT_DOMAIN("parent-domain");

    private final String value;

    PatternRule(String value) {
      this.value = value;
    }

    /**
     * The rule's name as TypeScript spells it.
     *
     * @return the name
     */
    public String value() {
      return value;
    }
  }

  /**
   * A pattern rule that a registration broke, and why.
   *
   * @param rule the rule
   * @param message a message naming the rule and the reason it exists, written for whoever
   *     registers the URI
   */
  public record PatternViolation(PatternRule rule, String message) {
    /** Checks the fields. */
    public PatternViolation {
      Objects.requireNonNull(rule, "rule");
      Objects.requireNonNull(message, "message");
    }
  }

  // A label no registry issues; a PSL hit on it catches `*.r.appspot.com` rules.
  private static final String CHILD_PROBE_LABEL = "udibo-public-suffix-probe";

  // RFC 3986 appendix B.
  private static final Pattern URI_PARTS =
      Pattern.compile("^(?:([^:/?#]+):)?(?://([^/?#]*))?([^?#]*)(\\?[^#]*)?(#.*)?$");
  private static final Pattern SCHEME = Pattern.compile("[A-Za-z][A-Za-z0-9+.-]*");

  // RFC 8252 §7.3 IP literals only; `localhost` is excluded per RFC 8252 §8.3.
  private static final Set<String> LOOPBACK_HOSTNAMES = Set.of("127.0.0.1", "[::1]");

  /** An absolute URL split into the parts the matcher compares, normalized as WHATWG does. */
  private record Url(
      String scheme,
      String username,
      String password,
      String hostname,
      String port,
      String path,
      String query,
      String fragment) {}

  private static @Nullable Url parse(String value) {
    Matcher m = URI_PARTS.matcher(value);
    if (!m.matches()) {
      return null;
    }
    String scheme = m.group(1);
    String authority = m.group(2);
    if (scheme == null || authority == null || !SCHEME.matcher(scheme).matches()) {
      return null;
    }
    scheme = scheme.toLowerCase(Locale.ROOT);
    String username = "";
    String password = "";
    int at = authority.lastIndexOf('@');
    if (at >= 0) {
      String userinfo = authority.substring(0, at);
      authority = authority.substring(at + 1);
      int colon = userinfo.indexOf(':');
      username = colon < 0 ? userinfo : userinfo.substring(0, colon);
      password = colon < 0 ? "" : userinfo.substring(colon + 1);
    }
    String rawHost = authority;
    String port = "";
    int portColon = authority.lastIndexOf(':');
    if (portColon >= 0 && authority.indexOf(']', portColon) < 0) {
      rawHost = authority.substring(0, portColon);
      port = authority.substring(portColon + 1);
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
    String hostname = hostname(rawHost);
    if (hostname == null) {
      return null;
    }
    String path = m.group(3);
    if (path.isEmpty()) {
      path = "/";
    }
    String query = m.group(4);
    String fragment = m.group(5);
    return new Url(
        scheme,
        username,
        password,
        hostname,
        port,
        path,
        query == null || query.equals("?") ? "" : query,
        fragment == null || fragment.equals("#") ? "" : fragment);
  }

  private static String defaultPort(String scheme) {
    return switch (scheme) {
      case "https", "wss" -> "443";
      case "http", "ws" -> "80";
      case "ftp" -> "21";
      default -> "";
    };
  }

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
      boolean ascii = decoded.chars().allMatch(c -> c < 0x80);
      if (!ascii) {
        try {
          decoded = IDN.toASCII(decoded, IDN.ALLOW_UNASSIGNED);
        } catch (IllegalArgumentException e) {
          return null;
        }
      }
      for (int i = 0; i < decoded.length(); i++) {
        if (" #%/:<>?@[\\]^|".indexOf(decoded.charAt(i)) >= 0 || decoded.charAt(i) < 0x21) {
          return null;
        }
      }
      for (String label : decoded.split("\\.", -1)) {
        if (!validAceLabel(label)) {
          return null;
        }
      }
    }
    return switch (Hosts.parse(decoded)) {
      case Hosts.Literal literal -> literal(literal.address());
      // Hosts.parse drops a trailing dot; a WHATWG hostname keeps it.
      case Hosts.Name name -> decoded.endsWith(".") ? name.name() + "." : name.name();
      case Hosts.Invalid invalid -> null;
    };
  }

  /**
   * A label that starts with {@code xn--} must be valid punycode, as the WHATWG parser requires;
   * other labels pass. Some runtimes skip that check, so every language makes it here.
   */
  private static boolean validAceLabel(String label) {
    if (!label.regionMatches(true, 0, "xn--", 0, 4)) {
      return true;
    }
    String unicode = IDN.toUnicode(label, IDN.ALLOW_UNASSIGNED);
    // IDN.toUnicode answers its input unchanged when the label does not decode.
    if (unicode.equals(label) || unicode.isEmpty()) {
      return false;
    }
    if (unicode.chars().allMatch(c -> c < 0x80)) {
      return true;
    }
    try {
      return IDN.toASCII(unicode, IDN.ALLOW_UNASSIGNED).equalsIgnoreCase(label);
    } catch (IllegalArgumentException e) {
      return false;
    }
  }

  private static String literal(InetAddress address) {
    if (!(address instanceof Inet6Address)) {
      return address.getHostAddress();
    }
    byte[] b = address.getAddress();
    int[] pieces = new int[8];
    for (int i = 0; i < 8; i++) {
      pieces[i] = ((b[2 * i] & 0xff) << 8) | (b[2 * i + 1] & 0xff);
    }
    // WHATWG compresses the first longest run of two or more zero pieces.
    int bestStart = -1;
    int bestLength = 1;
    for (int i = 0; i < 8; ) {
      if (pieces[i] != 0) {
        i++;
        continue;
      }
      int start = i;
      while (i < 8 && pieces[i] == 0) {
        i++;
      }
      if (i - start > bestLength) {
        bestStart = start;
        bestLength = i - start;
      }
    }
    StringBuilder out = new StringBuilder("[");
    for (int i = 0; i < 8; i++) {
      if (i == bestStart) {
        out.append(i == 0 ? "::" : ":");
        i += bestLength - 1;
        continue;
      }
      out.append(Integer.toHexString(pieces[i]));
      if (i < 7) {
        out.append(':');
      }
    }
    return out.append(']').toString();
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

  private static String @Nullable [] hostLabels(String hostname) {
    String normalized =
        hostname.endsWith(".") ? hostname.substring(0, hostname.length() - 1) : hostname;
    if (normalized.isEmpty()) {
      return null;
    }
    String[] labels = normalized.split("\\.", -1);
    for (String label : labels) {
      if (label.isEmpty()) {
        return null;
      }
    }
    return labels;
  }

  /**
   * Whether a registered redirect URI is a wildcard pattern rather than a literal URI. Says nothing
   * about whether the pattern is valid; use {@link #checkPattern} for that.
   *
   * @param redirectUri the registered redirect URI
   * @return whether it holds a {@code *}
   */
  public static boolean isPattern(String redirectUri) {
    return redirectUri.indexOf('*') >= 0;
  }

  /**
   * Checks a registered redirect URI pattern against the pattern rules.
   *
   * <p>Answers {@code null} when the value is safe to register, which includes any value with no
   * {@code *} in it. Otherwise answers the first violation, whose message is written to be shown to
   * whoever is registering the URI. {@link #match} applies the same check at request time.
   *
   * @param pattern the registered redirect URI
   * @param isPublicSuffix decides whether the domain under the wildcard is a public suffix; {@code
   *     null} refuses every pattern
   * @return the violated rule and why, or {@code null}
   */
  public static @Nullable PatternViolation checkPattern(
      String pattern, @Nullable IsPublicSuffix isPublicSuffix) {
    Objects.requireNonNull(pattern, "pattern");
    if (!isPattern(pattern)) {
      return null;
    }
    Url url = parse(pattern);
    if (url == null) {
      return new PatternViolation(
          PatternRule.SYNTAX,
          "\""
              + pattern
              + "\" is not a valid absolute URL, so it cannot be matched against a redirect_uri."
              + " Register the full callback URL, for example"
              + " https://myapp-*.myorg.example.com/auth/callback.");
    }
    if (!url.scheme().equals("https")) {
      return new PatternViolation(
          PatternRule.SCHEME,
          "\""
              + pattern
              + "\" must use https. A wildcard registration covers hosts that do not exist yet, so"
              + " the authorization code it receives has to be protected in transit.");
    }
    if (pattern.chars().filter(c -> c == '*').count() != 1) {
      return new PatternViolation(
          PatternRule.WILDCARD_COUNT,
          "\""
              + pattern
              + "\" must contain exactly one \"*\". More than one wildcard widens the set of"
              + " matching hosts past what can be reasoned about.");
    }
    String[] labels = hostLabels(url.hostname());
    if (labels == null) {
      return new PatternViolation(
          PatternRule.SYNTAX,
          "\""
              + pattern
              + "\" has an empty host label. Remove the repeated or leading \".\": a host like"
              + " \"a..example.com\" cannot resolve, and an empty label beside the wildcard would"
              + " match anything.");
    }
    if (labels[0].indexOf('*') < 0) {
      return new PatternViolation(
          PatternRule.WILDCARD_PLACEMENT,
          "\""
              + pattern
              + "\" may only use \"*\" in the leftmost part of the host, never in the scheme,"
              + " port, path, query, or fragment. A wildcard elsewhere would let an attacker"
              + " choose where the authorization code is sent.");
    }
    String parentDomain = String.join(".", List.of(labels).subList(1, labels.length));
    if (isPublicSuffix == null) {
      return new PatternViolation(
          PatternRule.PARENT_DOMAIN,
          "\""
              + pattern
              + "\" cannot be registered: this server has no Public Suffix List, so it cannot"
              + " tell whether \""
              + parentDomain
              + "\" is a namespace your organization controls or one anyone can obtain a host"
              + " under. Register the callback URLs in full, or ask the operator to configure"
              + " isPublicSuffix.");
    }
    if (isPublicSuffix.isPublicSuffix(parentDomain)) {
      return new PatternViolation(
          PatternRule.PARENT_DOMAIN,
          "\""
              + pattern
              + "\" wildcards \""
              + parentDomain
              + "\", which is a public suffix: anyone can register a name directly under it,"
              + " obtain a neighbouring host, and receive your authorization codes. Put the"
              + " wildcard under a domain your organization registered, for example"
              + " https://myapp-*.myorg."
              + parentDomain
              + "/callback.");
    }
    if (isPublicSuffix.isPublicSuffix(CHILD_PROBE_LABEL + "." + parentDomain)) {
      return new PatternViolation(
          PatternRule.PARENT_DOMAIN,
          "\""
              + pattern
              + "\" wildcards \""
              + parentDomain
              + "\", whose subdomains are each a public suffix belonging to a different"
              + " registrant, so a neighbouring host is available to anyone. Put the wildcard"
              + " under a domain your organization registered.");
    }
    return null;
  }

  // RFC 8252 §7.3 compares the text as sent: only the port may differ, and it must be a canonical
  // decimal port from 1 to 65535. No parsing, so 127.1, an empty userinfo or :080 never match.
  private static boolean matchesLoopback(String registration, String redirectUri) {
    if (isPattern(registration)) {
      return false;
    }
    String[] registered = splitRedirect(registration);
    String[] requested = splitRedirect(redirectUri);
    if (registered == null
        || requested == null
        || !registered[0].equals(requested[0])
        || !registered[2].equals(requested[2])) {
      return false;
    }
    String[] registeredHost = splitAuthority(registered[1]);
    String[] requestedHost = splitAuthority(requested[1]);
    return registeredHost != null
        && LOOPBACK_HOSTNAMES.contains(registeredHost[0])
        && requestedHost != null
        && requestedHost[0].equals(registeredHost[0])
        && (requestedHost[1].isEmpty() || canonicalPort(requestedHost[1].substring(1)));
  }

  /** Scheme, authority and the rest, for an http or https URI; {@code null} otherwise. */
  private static String @Nullable [] splitRedirect(String raw) {
    int at = raw.indexOf("://");
    if (at < 0) {
      return null;
    }
    String scheme = raw.substring(0, at);
    if (!scheme.equals("http") && !scheme.equals("https")) {
      return null;
    }
    String after = raw.substring(at + 3);
    int cut = after.length();
    for (int i = 0; i < after.length(); i++) {
      char c = after.charAt(i);
      if (c == '/' || c == '?' || c == '#') {
        cut = i;
        break;
      }
    }
    return new String[] {scheme, after.substring(0, cut), after.substring(cut)};
  }

  /** Host and port (with its colon, or empty) of an authority; {@code null} when malformed. */
  private static String @Nullable [] splitAuthority(String authority) {
    String host = authority;
    String port = "";
    if (authority.startsWith("[")) {
      int end = authority.indexOf(']');
      if (end < 0) {
        return null;
      }
      host = authority.substring(0, end + 1);
      port = authority.substring(end + 1);
    } else {
      int colon = authority.indexOf(':');
      if (colon >= 0) {
        host = authority.substring(0, colon);
        port = authority.substring(colon);
      }
    }
    return port.isEmpty() || port.startsWith(":") ? new String[] {host, port} : null;
  }

  private static boolean canonicalPort(String port) {
    if (port.isEmpty() || port.length() > 5 || port.charAt(0) < '1' || port.charAt(0) > '9') {
      return false;
    }
    for (int i = 1; i < port.length(); i++) {
      if (port.charAt(i) < '0' || port.charAt(i) > '9') {
        return false;
      }
    }
    return Integer.parseInt(port) <= 65535;
  }

  private static boolean matchesPattern(
      String pattern, String redirectUri, @Nullable IsPublicSuffix isPublicSuffix) {
    if (checkPattern(pattern, isPublicSuffix) != null) {
      return false;
    }
    Url patternUrl = parse(pattern);
    Url url = parse(redirectUri);
    if (patternUrl == null || url == null) {
      return false;
    }
    if (!url.scheme().equals("https")
        || !url.port().equals(patternUrl.port())
        || !url.username().equals(patternUrl.username())
        || !url.password().equals(patternUrl.password())
        || !url.path().equals(patternUrl.path())
        || !url.query().equals(patternUrl.query())
        || !url.fragment().equals(patternUrl.fragment())) {
      return false;
    }
    if (url.hostname().indexOf('*') >= 0 || url.hostname().endsWith(".")) {
      return false;
    }
    String[] patternLabels = hostLabels(patternUrl.hostname());
    String[] labels = hostLabels(url.hostname());
    if (patternLabels == null || labels == null || patternLabels.length != labels.length) {
      return false;
    }
    for (int i = 1; i < patternLabels.length; i++) {
      if (!patternLabels[i].equals(labels[i])) {
        return false;
      }
    }
    int star = patternLabels[0].indexOf('*');
    String prefix = patternLabels[0].substring(0, star);
    String suffix = patternLabels[0].substring(star + 1);
    String label = labels[0];
    return label.length() > prefix.length() + suffix.length()
        && label.startsWith(prefix)
        && label.endsWith(suffix);
  }

  /**
   * Finds the registered redirect URI that authorizes a requested {@code redirect_uri}.
   *
   * <p>Literal registrations are compared by exact string match, and an exact match always wins. A
   * registration whose host is a loopback IP literal is tried next, matching the text exactly
   * except for a canonical port. Only then are pattern registrations tried, under the rules of
   * {@link #checkPattern} plus: the requested URI must be {@code https}; {@code *} matches within
   * one host label and at least one character; port, userinfo, path, query and fragment must match
   * exactly; a requested host ending in {@code .} never matches; and a requested URI holding a
   * {@code *} never matches any registration.
   *
   * @param registered the client's registered redirect URIs
   * @param redirectUri the {@code redirect_uri} from the authorization request
   * @param isPublicSuffix decides whether the domain under a wildcard is a public suffix; {@code
   *     null} makes every pattern inert
   * @return the registered entry that authorized the request, or {@code null}
   */
  public static @Nullable String match(
      List<String> registered, String redirectUri, @Nullable IsPublicSuffix isPublicSuffix) {
    Objects.requireNonNull(redirectUri, "redirectUri");
    if (isPattern(redirectUri)) {
      return null;
    }
    for (String entry : registered) {
      if (entry.equals(redirectUri)) {
        return entry;
      }
    }
    for (String entry : registered) {
      if (matchesLoopback(entry, redirectUri)) {
        return entry;
      }
    }
    for (String entry : registered) {
      if (isPattern(entry) && matchesPattern(entry, redirectUri, isPublicSuffix)) {
        return entry;
      }
    }
    return null;
  }
}
