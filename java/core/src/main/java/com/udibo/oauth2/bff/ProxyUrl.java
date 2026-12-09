package com.udibo.oauth2.bff;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * Maps an inbound request URL onto a proxy's upstream base, as {@code
 * conformance/vectors/bff-proxy-url.json} pins (TypeScript's {@code resolveProxyUrl}, Rust's {@code
 * resolve_proxy_url}). Only the path and query travel, so the caller cannot steer the target; a
 * {@code .} or {@code ..} segment (encoded too) is refused rather than resolved, and so is a
 * segment that would become {@code ..} once an upstream decodes it again.
 */
final class ProxyUrl {
  /** Why a request path is refused. */
  enum Problem {
    INVALID_URL("invalid inbound URL"),
    MALFORMED_ESCAPE("proxy path segment has a malformed escape sequence"),
    HIDDEN_DOT_SEGMENT("proxy path segment hides a dot segment"),
    DOT_SEGMENT("proxy path has a dot segment"),
    CONTROL_CHARACTER("proxy path has a control character");

    private final String message;

    Problem(String message) {
      this.message = message;
    }

    String message() {
      return message;
    }
  }

  /** A request path the proxy refuses. */
  static final class RefusedPath extends Exception {
    private static final long serialVersionUID = 1L;

    /** Why it was refused. */
    final Problem problem;

    RefusedPath(Problem problem) {
      super(problem.message());
      this.problem = problem;
    }
  }

  private ProxyUrl() {}

  /**
   * Checks an upstream base: an absolute {@code http} or {@code https} URL with a host.
   *
   * @throws IllegalArgumentException when it is not one
   */
  static URI checkBase(String base) {
    URI uri;
    try {
      uri = new URI(base);
    } catch (java.net.URISyntaxException e) {
      throw new IllegalArgumentException("the proxy target is not a URL", e);
    }
    String scheme = uri.getScheme();
    if (scheme == null
        || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))
        || uri.getHost() == null
        || uri.getRawUserInfo() != null) {
      throw new IllegalArgumentException(
          "the proxy target must be an absolute http or https URL with a host and no user info");
    }
    return uri;
  }

  /** The origin of {@code base} as a WHATWG href spells it: lowercase, no default port. */
  private static String origin(URI base) {
    String scheme = String.valueOf(base.getScheme()).toLowerCase(Locale.ROOT);
    String host = String.valueOf(base.getHost()).toLowerCase(Locale.ROOT);
    int port = base.getPort();
    boolean defaultPort =
        port < 0
            || (scheme.equals("https") && port == 443)
            || (scheme.equals("http") && port == 80);
    return scheme + "://" + host + (defaultPort ? "" : ":" + port);
  }

  static String resolve(URI base, String requestUrl, @Nullable String stripPrefix)
      throws RefusedPath {
    for (int i = 0; i < requestUrl.length(); i++) {
      char c = requestUrl.charAt(i);
      if (c < 0x20 || c == 0x7f) {
        throw new RefusedPath(Problem.CONTROL_CHARACTER);
      }
    }
    int schemeEnd = requestUrl.indexOf("://");
    if (schemeEnd <= 0 || !validScheme(requestUrl.substring(0, schemeEnd))) {
      throw new RefusedPath(Problem.INVALID_URL);
    }
    String afterScheme = requestUrl.substring(schemeEnd + 3);
    if (afterScheme.isEmpty() || "/\\?#".indexOf(afterScheme.charAt(0)) >= 0) {
      throw new RefusedPath(Problem.INVALID_URL);
    }
    int pathStart = indexOfAny(afterScheme, "/\\?#", 0);
    String rest = pathStart < 0 ? "" : afterScheme.substring(pathStart);
    int queryStart = indexOfAny(rest, "?#", 0);
    String rawPath = queryStart < 0 ? rest : rest.substring(0, queryStart);
    for (String segment : rawPath.split("[/\\\\]", -1)) {
      String decoded = lenientDecode(segment);
      if (decoded.equals(".") || decoded.equals("..")) {
        throw new RefusedPath(Problem.DOT_SEGMENT);
      }
    }
    String rawQuery = null;
    if (queryStart >= 0 && rest.charAt(queryStart) == '?') {
      int hash = rest.indexOf('#', queryStart);
      rawQuery = hash < 0 ? rest.substring(queryStart + 1) : rest.substring(queryStart + 1, hash);
    }
    String path = encodePath(rawPath.replace('\\', '/'));
    if (path.isEmpty()) {
      path = "/";
    }
    if (stripPrefix != null) {
      String prefix =
          stripPrefix.endsWith("/")
              ? stripPrefix.substring(0, stripPrefix.length() - 1)
              : stripPrefix;
      if (path.equals(prefix)) {
        path = "/";
      } else if (path.startsWith(prefix) && path.startsWith("/", prefix.length())) {
        path = path.substring(prefix.length());
      }
    }
    for (String segment : path.split("/", -1)) {
      checkSafeSegment(segment);
    }
    String basePath =
        base.getRawPath() == null || base.getRawPath().isEmpty() ? "/" : base.getRawPath();
    if (basePath.endsWith("/")) {
      basePath = basePath.substring(0, basePath.length() - 1);
    }
    String suffix = path.startsWith("/") ? path : "/" + path;
    StringBuilder url = new StringBuilder(origin(base)).append(basePath).append(suffix);
    String inboundQuery = rawQuery == null || rawQuery.isEmpty() ? null : encodeQuery(rawQuery);
    String baseQuery = base.getRawQuery();
    List<Map.Entry<String, String>> pinned = baseQuery == null ? List.of() : formParse(baseQuery);
    if (pinned.isEmpty()) {
      if (inboundQuery != null) {
        url.append('?').append(inboundQuery);
      }
      return url.toString();
    }
    Set<String> names = new HashSet<>();
    for (Map.Entry<String, String> pair : pinned) {
      names.add(pair.getKey());
    }
    List<Map.Entry<String, String>> pairs = new ArrayList<>();
    for (Map.Entry<String, String> pair : formParse(inboundQuery == null ? "" : inboundQuery)) {
      if (!names.contains(pair.getKey())) {
        pairs.add(pair);
      }
    }
    pairs.addAll(pinned);
    StringBuilder query = new StringBuilder();
    for (Map.Entry<String, String> pair : pairs) {
      if (!query.isEmpty()) {
        query.append('&');
      }
      query.append(formEncode(pair.getKey())).append('=').append(formEncode(pair.getValue()));
    }
    if (!query.isEmpty()) {
      url.append('?').append(query);
    }
    return url.toString();
  }

  private static boolean validScheme(String scheme) {
    char first = scheme.charAt(0);
    if (!((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z'))) {
      return false;
    }
    for (int i = 1; i < scheme.length(); i++) {
      char c = scheme.charAt(i);
      if (!(Character.isLetterOrDigit(c) && c < 0x80) && c != '+' && c != '-' && c != '.') {
        return false;
      }
    }
    return true;
  }

  private static int indexOfAny(String text, String chars, int from) {
    for (int i = from; i < text.length(); i++) {
      if (chars.indexOf(text.charAt(i)) >= 0) {
        return i;
      }
    }
    return -1;
  }

  private static int hex(char c) {
    return c < 0x80 ? Character.digit(c, 16) : -1;
  }

  /** Decodes escapes; a malformed or non-UTF-8 one fails. */
  private static @Nullable String decode(String segment) {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream(segment.length());
    byte[] raw = segment.getBytes(StandardCharsets.UTF_8);
    for (int i = 0; i < raw.length; i++) {
      if (raw[i] == '%') {
        if (i + 2 >= raw.length
            || hex((char) (raw[i + 1] & 0xff)) < 0
            || hex((char) (raw[i + 2] & 0xff)) < 0) {
          return null;
        }
        bytes.write(hex((char) raw[i + 1]) * 16 + hex((char) raw[i + 2]));
        i += 2;
      } else {
        bytes.write(raw[i]);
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

  private static String lenientDecode(String segment) {
    String decoded = decode(segment);
    return decoded == null ? "" : decoded;
  }

  private static void checkSafeSegment(String segment) throws RefusedPath {
    String decoded = decode(segment);
    if (decoded == null) {
      throw new RefusedPath(Problem.MALFORMED_ESCAPE);
    }
    if (climbs(decoded)) {
      throw new RefusedPath(Problem.HIDDEN_DOT_SEGMENT);
    }
    String again = decode(decoded);
    if (again != null && !again.equals(decoded) && climbs(again)) {
      throw new RefusedPath(Problem.HIDDEN_DOT_SEGMENT);
    }
  }

  private static boolean climbs(String decoded) {
    for (String part : decoded.split("[/\\\\]", -1)) {
      int semicolon = part.indexOf(';');
      if ((semicolon < 0 ? part : part.substring(0, semicolon)).equals("..")) {
        return true;
      }
    }
    return false;
  }

  /** WHATWG's path percent-encode set, as Rust's url crate applies it. */
  private static String encodePath(String path) {
    return percentEncode(path, " \"#<>?`{}");
  }

  /** WHATWG's special-query percent-encode set. */
  private static String encodeQuery(String query) {
    return percentEncode(query, " \"#<>'");
  }

  private static String percentEncode(String text, String set) {
    StringBuilder out = new StringBuilder(text.length());
    for (byte b : text.getBytes(StandardCharsets.UTF_8)) {
      int c = b & 0xff;
      if (c < 0x21 || c > 0x7e || set.indexOf(c) >= 0) {
        out.append('%').append(hexDigit(c >> 4)).append(hexDigit(c & 0xf));
      } else {
        out.append((char) c);
      }
    }
    return out.toString();
  }

  private static char hexDigit(int value) {
    return "0123456789ABCDEF".charAt(value);
  }

  /** The application/x-www-form-urlencoded parser: {@code +} is a space, bad escapes kept. */
  private static List<Map.Entry<String, String>> formParse(String query) {
    List<Map.Entry<String, String>> pairs = new ArrayList<>();
    for (String part : query.split("&", -1)) {
      if (part.isEmpty()) {
        continue;
      }
      int equals = part.indexOf('=');
      String name = equals < 0 ? part : part.substring(0, equals);
      String value = equals < 0 ? "" : part.substring(equals + 1);
      pairs.add(Map.entry(formDecode(name), formDecode(value)));
    }
    return pairs;
  }

  private static String formDecode(String text) {
    byte[] raw = text.replace('+', ' ').getBytes(StandardCharsets.UTF_8);
    ByteArrayOutputStream bytes = new ByteArrayOutputStream(raw.length);
    for (int i = 0; i < raw.length; i++) {
      if (raw[i] == '%'
          && i + 2 < raw.length
          && hex((char) (raw[i + 1] & 0xff)) >= 0
          && hex((char) (raw[i + 2] & 0xff)) >= 0) {
        bytes.write(hex((char) raw[i + 1]) * 16 + hex((char) raw[i + 2]));
        i += 2;
      } else {
        bytes.write(raw[i]);
      }
    }
    return new String(bytes.toByteArray(), StandardCharsets.UTF_8);
  }

  /** The application/x-www-form-urlencoded serializer. */
  private static String formEncode(String text) {
    StringBuilder out = new StringBuilder(text.length());
    for (byte b : text.getBytes(StandardCharsets.UTF_8)) {
      int c = b & 0xff;
      if ((c >= 'a' && c <= 'z')
          || (c >= 'A' && c <= 'Z')
          || (c >= '0' && c <= '9')
          || c == '*'
          || c == '-'
          || c == '.'
          || c == '_') {
        out.append((char) c);
      } else if (c == ' ') {
        out.append('+');
      } else {
        out.append('%').append(hexDigit(c >> 4)).append(hexDigit(c & 0xf));
      }
    }
    return out.toString();
  }
}
