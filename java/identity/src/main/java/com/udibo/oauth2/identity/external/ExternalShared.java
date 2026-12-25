package com.udibo.oauth2.identity.external;

import com.udibo.oauth2.Pkce;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import com.udibo.oauth2.identity.Identifiers;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.URLEncoder;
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

  private static final java.util.regex.Pattern LOOPBACK_PREFIX =
      java.util.regex.Pattern.compile(
          "^http://(localhost|127\\.0\\.0\\.1|\\[::1\\])([:/?]|$)",
          java.util.regex.Pattern.CASE_INSENSITIVE);

  /**
   * Whether {@code value} is an {@code https} URL with a host and no user information or fragment,
   * or plain {@code http} on a host written exactly {@code localhost}, {@code 127.0.0.1} or {@code
   * [::1]}: the rule for provider endpoints and callback URIs, so secrets never travel in
   * cleartext.
   */
  static boolean isProviderUrl(String value) {
    if (value.indexOf('#') >= 0 || value.indexOf('\\') >= 0) {
      return false;
    }
    java.net.URI url;
    try {
      url = new java.net.URI(value);
    } catch (java.net.URISyntaxException e) {
      return false;
    }
    String scheme = url.getScheme();
    String host = url.getHost();
    if (scheme == null
        || url.isOpaque()
        || url.getRawUserInfo() != null
        || host == null
        || host.isEmpty()) {
      return false;
    }
    scheme = scheme.toLowerCase(java.util.Locale.ROOT);
    if (scheme.equals("https")) {
      return true;
    }
    String lower = host.toLowerCase(java.util.Locale.ROOT);
    return scheme.equals("http")
        && LOOPBACK_PREFIX.matcher(value).find()
        && (lower.equals("localhost") || lower.equals("127.0.0.1") || lower.equals("[::1]"));
  }

  private static final java.util.regex.Pattern LOCALHOST_SUBDOMAIN =
      java.util.regex.Pattern.compile("^([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)+localhost$");
  private static final java.util.regex.Pattern LOCALHOST_SUBDOMAIN_PREFIX =
      java.util.regex.Pattern.compile(
          "^http://([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)+localhost([:/?]|$)",
          java.util.regex.Pattern.CASE_INSENSITIVE);

  /**
   * Whether {@code value} may be a callback URI: a {@linkplain #isProviderUrl provider URL}, or
   * plain {@code http} on a subdomain of {@code localhost} (which resolves to loopback), with no
   * user information or fragment.
   */
  static boolean isCallbackUri(String value) {
    if (isProviderUrl(value)) {
      return true;
    }
    if (value.indexOf('#') >= 0 || value.indexOf('\\') >= 0) {
      return false;
    }
    java.net.URI url;
    try {
      url = new java.net.URI(value);
    } catch (java.net.URISyntaxException e) {
      return false;
    }
    String host = url.getHost();
    return !url.isOpaque()
        && url.getRawUserInfo() == null
        && host != null
        && LOCALHOST_SUBDOMAIN_PREFIX.matcher(value).find()
        && LOCALHOST_SUBDOMAIN.matcher(host.toLowerCase(java.util.Locale.ROOT)).matches();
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

  /** The limits on each request a connector sends. */
  static HttpLimits limits() {
    return new HttpLimits(PROVIDER_REQUEST_TIMEOUT, MAX_PROVIDER_RESPONSE_BYTES);
  }

  /** Whether {@code status} is 2xx. */
  static boolean isSuccess(int status) {
    return status >= 200 && status <= 299;
  }

  /** Sends a GET with {@code headers} within the connector limits. */
  static HttpResponse get(HttpTransport transport, String url, Map<String, String> headers)
      throws Exception {
    HttpRequest.Builder builder = HttpRequest.builder("GET", URI.create(url));
    for (Map.Entry<String, String> header : headers.entrySet()) {
      builder.header(header.getKey(), header.getValue());
    }
    return transport.send(builder.build(), limits());
  }

  /** {@code : <body>} for an error message, bounded, or empty for a blank body. */
  static String errorBodySuffix(byte[] body) {
    String snippet = sanitizeProviderText(new String(body, StandardCharsets.UTF_8));
    return snippet.isEmpty() ? "" : ": " + snippet;
  }

  /** Appends the PKCE challenge and the {@code prompt}, each only when {@code input} has one. */
  static void addPkceAndPrompt(
      List<Map.Entry<String, String>> params, ExternalAuthorizationUrlInput input) {
    Secret verifier = input.codeVerifier();
    if (verifier != null && !verifier.expose().isEmpty()) {
      params.add(Map.entry("code_challenge", Pkce.codeChallenge(verifier)));
      params.add(Map.entry("code_challenge_method", Pkce.S256));
    }
    String prompt = input.prompt();
    if (prompt != null && !prompt.isEmpty()) {
      params.add(Map.entry("prompt", prompt));
    }
  }

  /**
   * A failure reading {@code source}, as {@code provider_error}. An interruption is rethrown as it
   * is.
   */
  static ExternalAuthException readFailed(
      String provider, String source, Exception error, int maxBytes) throws InterruptedException {
    if (error instanceof InterruptedException interrupted) {
      throw interrupted;
    }
    String message =
        error instanceof HttpTransportException transport
                && transport.kind() == HttpTransportException.Kind.RESPONSE_TOO_LARGE
            ? source
                + " response exceeded "
                + maxBytes
                + " bytes — refusing to parse a response this large."
            : "could not reach " + source + " (" + describe(error) + "). Try again.";
    return new ExternalAuthException(
        provider, ExternalAuthErrorCode.PROVIDER_ERROR, message, error);
  }

  /** A string member, or {@code null}. */
  static @Nullable String stringMember(Map<String, @Nullable Object> object, String name) {
    return object.get(name) instanceof String text ? text : null;
  }

  /**
   * Encodes pairs as {@code application/x-www-form-urlencoded}, as {@code URLSearchParams} does.
   */
  static String formEncode(List<Map.Entry<String, String>> pairs) {
    StringBuilder out = new StringBuilder();
    for (Map.Entry<String, String> pair : pairs) {
      if (out.length() > 0) {
        out.append('&');
      }
      out.append(URLEncoder.encode(pair.getKey(), StandardCharsets.UTF_8));
      out.append('=');
      out.append(URLEncoder.encode(pair.getValue(), StandardCharsets.UTF_8));
    }
    return out.toString();
  }

  /**
   * {@code url} with each of {@code params} set as {@code URLSearchParams.set} does: the first
   * existing value replaced in place and any others removed, or the pair appended. The fragment
   * stays.
   *
   * @throws IllegalArgumentException when {@code url} is not an absolute URL
   */
  static String withQueryParams(String url, List<Map.Entry<String, String>> params) {
    URI parsed = URI.create(url);
    if (!parsed.isAbsolute() || parsed.isOpaque()) {
      throw new IllegalArgumentException("not an absolute URL");
    }
    int hash = url.indexOf('#');
    String fragment = hash < 0 ? "" : url.substring(hash);
    String withoutFragment = hash < 0 ? url : url.substring(0, hash);
    int question = withoutFragment.indexOf('?');
    String base = question < 0 ? withoutFragment : withoutFragment.substring(0, question);
    List<Map.Entry<String, String>> pairs =
        new ArrayList<>(
            question < 0 ? List.of() : formDecode(withoutFragment.substring(question + 1)));
    for (Map.Entry<String, String> param : params) {
      boolean seen = false;
      for (int i = 0; i < pairs.size(); i++) {
        if (!pairs.get(i).getKey().equals(param.getKey())) {
          continue;
        }
        if (seen) {
          pairs.remove(i--);
        } else {
          seen = true;
          pairs.set(i, Map.entry(param.getKey(), param.getValue()));
        }
      }
      if (!seen) {
        pairs.add(Map.entry(param.getKey(), param.getValue()));
      }
    }
    return pairs.isEmpty() ? base + fragment : base + "?" + formEncode(pairs) + fragment;
  }
}
