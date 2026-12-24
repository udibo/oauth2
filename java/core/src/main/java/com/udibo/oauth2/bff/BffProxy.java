package com.udibo.oauth2.bff;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.SocketHttpTransport;
import com.udibo.oauth2.internal.Challenges;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * Forwards the browser's API calls to an upstream API with the session's access token: the BFF's
 * proxy. It refuses a credentialed call without the CSRF header, answers {@code 401} without a
 * session, refreshes a token near expiry first, and retries once after a refresh when the upstream
 * answers {@code invalid_token}. Only {@link #DEFAULT_FORWARD_HEADERS} (or the configured list)
 * reach the upstream; its {@code Set-Cookie} and {@code Access-Control-*} headers never reach the
 * browser, a {@code Location} on the upstream is mapped back under the mount prefix, and the
 * response is marked {@code private} so no shared cache keeps it.
 *
 * <p>Build one with {@link Bff#proxy}, and mount {@link #handle} at the prefix.
 */
public final class BffProxy {
  /**
   * The request headers forwarded upstream unless {@link ProxyOptions#forwardHeaders} replaces the
   * list: content negotiation, conditional requests, ranges and the common tracing headers.
   */
  public static final List<String> DEFAULT_FORWARD_HEADERS =
      List.of(
          "accept",
          "accept-language",
          "content-language",
          "content-type",
          "if-match",
          "if-modified-since",
          "if-none-match",
          "if-unmodified-since",
          "range",
          "user-agent",
          "baggage",
          "traceparent",
          "tracestate",
          "x-request-id");

  // RFC 9110 section 7.6.1: connection-specific, never proxied in either direction.
  private static final List<String> HOP_BY_HOP_HEADERS =
      List.of(
          "connection",
          "keep-alive",
          "proxy-authenticate",
          "proxy-authorization",
          "te",
          "trailer",
          "transfer-encoding",
          "upgrade");

  private static final List<String> NEVER_FORWARDED_REQUEST_HEADERS =
      List.of("accept-encoding", "authorization", "content-length", "cookie", "cookie2", "host");

  private static final List<String> DECODED_BODY_RESPONSE_HEADERS =
      List.of("content-encoding", "content-length");

  private static final Set<String> URL_VALUED_RESPONSE_HEADERS =
      Set.of("location", "content-location");

  private final Bff bff;
  private final URI base;
  private final Set<String> allowed;
  private final @Nullable String stripPrefix;
  private final String mountPrefix;
  private final boolean retryOn401;
  private final HttpTransport transport;
  private final HttpLimits limits;

  BffProxy(Bff bff, String target, ProxyOptions options) {
    this.bff = bff;
    this.base = ProxyUrl.checkBase(target);
    this.allowed = forwardHeaders(options.forwardHeaders(), bff.csrfHeaderName().orElse(null));
    this.stripPrefix = options.stripPrefix();
    String prefix = options.stripPrefix() == null ? "" : options.stripPrefix();
    this.mountPrefix = prefix.endsWith("/") ? prefix.substring(0, prefix.length() - 1) : prefix;
    this.retryOn401 = options.retryOn401();
    HttpTransport configured = options.transport();
    this.transport =
        configured != null
            ? configured
            : SocketHttpTransport.builder().allowPrivateNetwork(true).build();
    this.limits = new HttpLimits(options.timeout(), options.maxResponseBytes());
  }

  private static Set<String> forwardHeaders(
      @Nullable List<String> configured, @Nullable String csrfHeader) {
    Set<String> denied = new HashSet<>(HOP_BY_HOP_HEADERS);
    denied.addAll(NEVER_FORWARDED_REQUEST_HEADERS);
    if (csrfHeader != null) {
      denied.add(csrfHeader.toLowerCase(Locale.ROOT));
    }
    Set<String> allowed = new HashSet<>();
    for (String name : configured != null ? configured : DEFAULT_FORWARD_HEADERS) {
      String lower = name.toLowerCase(Locale.ROOT);
      if (denied.contains(lower)) {
        continue;
      }
      try {
        HttpHeaders.of(lower, "");
      } catch (IllegalArgumentException e) {
        throw new IllegalArgumentException(
            "the proxy forwardHeaders entry \"" + name + "\" is not a header name", e);
      }
      allowed.add(lower);
    }
    return Set.copyOf(allowed);
  }

  /**
   * The upstream base URL.
   *
   * @return the base
   */
  public URI base() {
    return base;
  }

  /**
   * Forwards one API call and answers the upstream's response, or the BFF's own: {@code 403} from
   * the CSRF guard, {@code 400} for a path that hides a dot segment, {@code 401} without a session,
   * {@code 502} when a refresh or the upstream is unavailable.
   *
   * @param request the browser's request, its URI absolute or a path with a query
   * @return the response for the browser, with the BFF's cookies
   * @throws com.udibo.oauth2.OAuth2Exception when the session store fails
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse handle(HttpRequest request) throws InterruptedException {
    CookieJar jar = CookieJar.fromHeaders(request.headers());
    String origin = bff.originOverride(request);
    if (bff.csrfRefuses(jar, request)) {
      return Bff.finish(jar, Bff.csrfReject());
    }
    String url;
    try {
      url = upstreamUrl(request.uri());
    } catch (ProxyUrl.RefusedPath e) {
      return Bff.finish(jar, Bff.errorJson(400, "invalid_request", "invalid proxy path"));
    }
    Bff.Refreshed resolved;
    try {
      resolved = bff.resolveSessionEntry(jar, origin);
    } catch (SessionCookieTooLargeException e) {
      return Bff.finish(
          jar, Bff.errorJson(500, "server_error", "the session is too large for its cookie"));
    }
    if (resolved.kind() == Bff.Kind.UNAVAILABLE) {
      return Bff.finish(jar, unavailable("token refresh temporarily unavailable"));
    }
    Bff.SessionEntry entry = resolved.entry();
    if (entry == null) {
      return Bff.finish(jar, invalidToken("no active session"));
    }
    HttpHeaders headers = upstreamHeaders(request.headers());
    boolean hasBody = request.bodyLength() > 0;
    HttpResponse response = send(request, url, headers, entry);
    if (response == null) {
      return Bff.finish(jar, unavailable("upstream request failed"));
    }
    boolean canRetry = retryOn401 && !hasBody && entry.data().refreshToken() != null;
    if (canRetry && isInvalidTokenChallenge(response.status(), response.headers())) {
      Bff.Refreshed refreshed;
      try {
        refreshed = bff.refreshSessionEntry(jar, entry, origin);
      } catch (SessionCookieTooLargeException e) {
        return Bff.finish(
            jar, Bff.errorJson(500, "server_error", "the session is too large for its cookie"));
      }
      Bff.SessionEntry next = refreshed.entry();
      if (refreshed.kind() == Bff.Kind.UNAVAILABLE) {
        return Bff.finish(jar, unavailable("token refresh temporarily unavailable"));
      }
      if (next == null) {
        return Bff.finish(jar, invalidToken("session refresh failed"));
      }
      response = send(request, url, headers, next);
      if (response == null) {
        return Bff.finish(jar, unavailable("upstream request failed"));
      }
    }
    return Bff.finish(
        jar,
        HttpResponse.of(
            response.status(),
            downstreamHeaders(response.headers(), response.bodyLength() > 0, url),
            response.body()));
  }

  private @Nullable HttpResponse send(
      HttpRequest request, String url, HttpHeaders headers, Bff.SessionEntry entry)
      throws InterruptedException {
    HttpRequest upstream =
        HttpRequest.builder(request.method(), URI.create(url))
            .headers(
                headers.toBuilder()
                    .set("authorization", "Bearer " + entry.data().tokens().accessToken().expose())
                    .build())
            .body(request.body())
            .build();
    try {
      return transport.send(upstream, limits);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return null;
    }
  }

  private String upstreamUrl(URI uri) throws ProxyUrl.RefusedPath {
    String raw = uri.toString();
    try {
      return ProxyUrl.resolve(base, raw, stripPrefix);
    } catch (ProxyUrl.RefusedPath e) {
      if (uri.isAbsolute()) {
        throw e;
      }
      return ProxyUrl.resolve(base, "http://localhost" + raw, stripPrefix);
    }
  }

  private HttpHeaders upstreamHeaders(HttpHeaders inbound) {
    Map<String, List<String>> values = new LinkedHashMap<>();
    for (HttpHeaders.Field field : inbound.fields()) {
      String name = field.name().toLowerCase(Locale.ROOT);
      if (allowed.contains(name)) {
        values.computeIfAbsent(name, k -> new ArrayList<>()).add(field.value());
      }
    }
    HttpHeaders.Builder headers = HttpHeaders.builder();
    values.forEach((name, list) -> headers.set(name, String.join(", ", list)));
    return headers.build();
  }

  /**
   * Whether an upstream answer is {@code 401} with a Bearer challenge naming {@code
   * error="invalid_token"}: the token expired or was revoked early, so a refresh may help. Another
   * scheme's {@code invalid_token}, or one inside a quoted value, does not count.
   *
   * @param status the upstream's status
   * @param headers the upstream's headers
   * @return whether to refresh and retry
   */
  public static boolean isInvalidTokenChallenge(int status, HttpHeaders headers) {
    if (status != 401) {
      return false;
    }
    return Challenges.reportsError(headers.all("www-authenticate"), "Bearer", "invalid_token");
  }

  private HttpHeaders downstreamHeaders(HttpHeaders upstream, boolean hasBody, String url) {
    Set<String> denied = new HashSet<>(HOP_BY_HOP_HEADERS);
    denied.add("set-cookie");
    for (String named : String.join(",", upstream.all("connection")).split(",", -1)) {
      String trimmed = named.strip().toLowerCase(Locale.ROOT);
      if (!trimmed.isEmpty()) {
        denied.add(trimmed);
      }
    }
    if (hasBody) {
      denied.addAll(DECODED_BODY_RESPONSE_HEADERS);
    }
    HttpHeaders.Builder headers = HttpHeaders.builder();
    for (HttpHeaders.Field field : upstream.fields()) {
      String name = field.name().toLowerCase(Locale.ROOT);
      // The BFF's origin decides its own CORS policy: an upstream that reflects
      // Access-Control-Allow-Origin must not open the cookie-authenticated proxy.
      if (denied.contains(name) || name.startsWith("access-control-")) {
        continue;
      }
      String value =
          URL_VALUED_RESPONSE_HEADERS.contains(name)
              ? rewriteUpstreamUrl(field.value(), url)
              : field.value();
      headers.add(field.name(), value);
    }
    HttpHeaders built = headers.build();
    HttpHeaders.Builder out = built.toBuilder();
    List<String> vary = built.all("vary");
    if (vary.isEmpty()) {
      out.set("vary", "Cookie");
    } else {
      String existing = String.join(", ", vary);
      boolean present = false;
      for (String token : existing.split(",", -1)) {
        present |= token.strip().equalsIgnoreCase("cookie");
      }
      if (!existing.strip().equals("*") && !present) {
        out.set("vary", existing + ", Cookie");
      }
    }
    out.set("cache-control", privateCacheControl(built.all("cache-control")));
    out.set("x-content-type-options", "nosniff");
    return out.build();
  }

  // RFC 9111 section 3.5 covers the upstream Authorization, not the browser's cookie. Only a bare
  // private or no-store keeps shared caches out: private="x" hides only those fields.
  private static String privateCacheControl(List<String> upstream) {
    List<String> directives = new ArrayList<>();
    for (String directive : String.join(",", upstream).split(",", -1)) {
      if (!directive.isBlank()) {
        directives.add(directive.strip());
      }
    }
    for (String directive : directives) {
      if (directive.equalsIgnoreCase("private") || directive.equalsIgnoreCase("no-store")) {
        return String.join(", ", directives);
      }
    }
    directives.removeIf(directive -> {
      String lower = directive.toLowerCase(Locale.ROOT);
      return lower.equals("public") || lower.startsWith("s-maxage");
    });
    directives.add(0, "private");
    return String.join(", ", directives);
  }

  /**
   * Maps an upstream URL under the base back under the mount prefix; leaves any other alone, and
   * one the browser would then read as another site ({@code //host}).
   */
  private String rewriteUpstreamUrl(String value, String upstreamUrl) {
    URI resolved;
    try {
      URI reference = new URI(value);
      URI target = new URI(upstreamUrl);
      // RFC 3986 section 5.2.2: a reference with no path keeps the base's, and its query unless the
      // reference has one. URI.resolve drops both.
      boolean pathless =
          !reference.isAbsolute()
              && reference.getRawAuthority() == null
              && reference.getRawPath().isEmpty();
      String kept = target.getRawPath();
      if (reference.getRawQuery() == null && target.getRawQuery() != null) {
        kept += "?" + target.getRawQuery();
      }
      resolved = target.resolve(pathless ? new URI(kept + value) : reference);
    } catch (URISyntaxException | IllegalArgumentException e) {
      return value;
    }
    String resolvedOrigin = Bff.origin(resolved.toString());
    if (resolvedOrigin == null || !resolvedOrigin.equals(Bff.origin(base.toString()))) {
      return value;
    }
    String basePath = base.getRawPath() == null ? "" : base.getRawPath();
    if (basePath.endsWith("/")) {
      basePath = basePath.substring(0, basePath.length() - 1);
    }
    String path = resolved.getRawPath() == null ? "" : withoutDotSegments(resolved.getRawPath());
    boolean underBase =
        basePath.isEmpty()
            || path.equals(basePath)
            || (path.startsWith(basePath) && path.startsWith("/", basePath.length()));
    if (!underBase) {
      return value;
    }
    String suffix = path.substring(basePath.length());
    if (suffix.isEmpty()) {
      suffix = "/";
    }
    String rewritten = mountPrefix + suffix;
    if (rewritten.startsWith("//")) {
      return value;
    }
    String query = resolved.getRawQuery();
    String fragment = resolved.getRawFragment();
    return rewritten
        + (query == null || query.isEmpty() ? "" : "?" + query)
        + (fragment == null || fragment.isEmpty() ? "" : "#" + fragment);
  }

  // A browser reads %2e as a dot, so both spellings are resolved as it would resolve them.
  private static String withoutDotSegments(String path) {
    List<String> kept = new ArrayList<>();
    String[] segments = path.split("/", -1);
    for (int i = 0; i < segments.length; i++) {
      String segment = segments[i].replaceAll("(?i)%2e", ".");
      boolean parent = segment.equals("..");
      if (!parent && !segment.equals(".")) {
        kept.add(segments[i]);
        continue;
      }
      if (parent && kept.size() > 1) {
        kept.remove(kept.size() - 1);
      }
      if (i == segments.length - 1) {
        kept.add("");
      }
    }
    return String.join("/", kept);
  }

  private static HttpResponse invalidToken(String description) {
    HttpResponse error = Bff.errorJson(401, "invalid_token", description);
    return HttpResponse.of(
        401,
        error.headers().toBuilder()
            .set("www-authenticate", "Bearer error=\"invalid_token\"")
            .build(),
        error.body());
  }

  private static HttpResponse unavailable(String description) {
    return Bff.errorJson(502, "temporarily_unavailable", description);
  }

  @Override
  public String toString() {
    return "BffProxy[" + base + "]";
  }
}
