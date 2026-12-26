package com.udibo.oauth2.identity;

import com.udibo.oauth2.Form;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.internal.Json;
import java.math.BigDecimal;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * The password flows of an {@link IdentityService} as HTTP routes over {@code oauth2.http}:
 * sign-up, sign-in, the password-reset request, the password reset and email verification, each a
 * {@code POST}. The service methods stay the real API; call them from your own handlers for
 * anything these routes do not fit. {@code servlet.IdentityServlet} serves them on Jakarta Servlet.
 *
 * <p>Only the password flows are here. MFA, passwordless sign-in and external providers carry
 * policy only the application can choose (where a pending challenge lives, whether a rate limit is
 * shown, how an external account is linked), so call their service methods from your own routes.
 *
 * <p>Sessions stay in the application: sign-up and sign-in hand the user to {@link
 * Builder#onAuthenticated}, which starts the session and answers; without it those two routes are
 * not served. Email verification reads the signed-in user through {@link Builder#sessionUserId} and
 * is served only with it.
 *
 * <p>Bodies are JSON or {@code application/x-www-form-urlencoded}; answers are {@code {"ok":true}}
 * or {@code {"error": code}}. A JSON body keeps each field's type except {@code password}, {@code
 * identifier}, {@code email} and {@code token}, which become strings as JavaScript's {@code
 * String()} makes them; a form body is all strings. Every route reads at most {@link
 * Builder#maxBodyBytes} and answers a larger body {@code 413 {"error":"invalid_request"}}. A form
 * post is what a cross-site page can forge, so unless {@link Builder#withoutCsrf()} turns it off,
 * every route refuses a request a browser reports as cross-site with {@code 403
 * {"error":"forbidden_origin"}}: a {@code Sec-Fetch-Site} of {@code same-origin} or {@code none}
 * passes, any other passes only from an {@link Builder#allowedOrigins allowed origin}, and without
 * {@code Sec-Fetch-Site} the {@code Origin} must be allowed or the request's own (an {@code https}
 * page may post to an {@code http} URL on the same host, as behind a TLS-terminating proxy). A
 * request with neither header passes, since forgery needs a browser.
 *
 * <p>An {@link IdentityException} answers {@code {"error": code}} with its status and, when it
 * carries one, a {@code Retry-After} in whole seconds rounded up. Any other failure propagates.
 *
 * @param <TUser> the application's user type
 */
public final class IdentityRoutes<TUser extends IdentityUser> {
  /** The body limit unless {@link Builder#maxBodyBytes} sets another: 64 KiB. */
  public static final int DEFAULT_MAX_BODY_BYTES = 64 * 1024;

  private static final Set<String> STRING_FIELDS =
      Set.of("password", "identifier", "email", "token");
  private static final Set<String> SAFE_METHODS = Set.of("GET", "HEAD", "OPTIONS");

  /**
   * Starts the application's session for a user a route authenticated, and answers.
   *
   * @param <TUser> the application's user type
   */
  @FunctionalInterface
  public interface OnAuthenticated<TUser> {
    /**
     * Answers a successful sign-up or sign-in.
     *
     * @param request the request
     * @param user the authenticated user
     * @param action which route authenticated them
     * @return the response, such as a redirect carrying the session cookie
     * @throws Exception when starting the session fails; an {@link IdentityException} answers with
     *     its code
     */
    HttpResponse respond(HttpRequest request, TUser user, AuthenticatedAction action)
        throws Exception;
  }

  /** Reads the id of the user the application has signed in on a request. */
  @FunctionalInterface
  public interface SessionUserId {
    /**
     * Reads the signed-in user.
     *
     * @param request the request
     * @return the user's id, or {@code null} without a session
     * @throws Exception when the session cannot be read
     */
    @Nullable String read(HttpRequest request) throws Exception;
  }

  private final IdentityService<TUser> service;
  private final IdentityPaths paths;
  private final @Nullable Set<String> allowedOrigins;
  private final int maxBodyBytes;
  private final @Nullable OnAuthenticated<TUser> onAuthenticated;
  private final @Nullable SessionUserId sessionUserId;

  private IdentityRoutes(Builder<TUser> b) {
    this.service = b.service;
    this.paths = b.paths;
    this.allowedOrigins = b.csrf ? Set.copyOf(b.allowedOrigins) : null;
    this.maxBodyBytes = b.maxBodyBytes;
    this.onAuthenticated = b.onAuthenticated;
    this.sessionUserId = b.sessionUserId;
  }

  /**
   * Starts routes over {@code service}, with the default paths, the cross-site guard on and a 64
   * KiB body limit. Only the two password-reset routes are served until the hooks are set.
   *
   * @param service the identity service
   * @param <TUser> the application's user type
   * @return the builder
   */
  public static <TUser extends IdentityUser> Builder<TUser> builder(
      IdentityService<TUser> service) {
    return new Builder<>(service);
  }

  /**
   * The paths the routes answer at.
   *
   * @return the paths
   */
  public IdentityPaths paths() {
    return paths;
  }

  /**
   * Whether the sign-up and sign-in routes are served, which needs {@link Builder#onAuthenticated}.
   *
   * @return whether they are served
   */
  public boolean servesSignUpAndSignIn() {
    return onAuthenticated != null;
  }

  /**
   * Whether the email-verification route is served, which needs {@link Builder#sessionUserId}.
   *
   * @return whether it is served
   */
  public boolean servesVerifyEmail() {
    return sessionUserId != null;
  }

  /**
   * The paths of the routes that are served, for mapping an adapter to each of them.
   *
   * @return the paths
   */
  public List<String> servedPaths() {
    List<String> served = new ArrayList<>();
    if (servesSignUpAndSignIn()) {
      served.add(paths.signUp());
      served.add(paths.signIn());
    }
    served.add(paths.requestPasswordReset());
    served.add(paths.resetPassword());
    if (servesVerifyEmail()) {
      served.add(paths.verifyEmail());
    }
    return List.copyOf(served);
  }

  /**
   * Answers a request to one of the served paths: the route whose path matches {@code path} runs,
   * after the cross-site guard. Another path answers {@code 404}, and a served path answers any
   * method but {@code POST} with {@code 405} and {@code Allow: POST}.
   *
   * @param path the request's path as the adapter matched it, such as {@code /auth/signin}
   * @param request the request, with its body
   * @return the response
   * @throws Exception when a hook or the service fails with anything but an {@link
   *     IdentityException}
   */
  public HttpResponse handle(String path, HttpRequest request) throws Exception {
    Route route = route(path);
    if (route == null) {
      return HttpResponse.of(404, HttpHeaders.EMPTY, new byte[0]);
    }
    if (!isTrustedOrigin(request)) {
      return error(IdentityErrorCode.FORBIDDEN_ORIGIN.value(), 403, null);
    }
    if (!request.method().equals("POST")) {
      return HttpResponse.of(405, HttpHeaders.of("Allow", "POST"), new byte[0]);
    }
    if (request.body().length > maxBodyBytes) {
      return error("invalid_request", 413, null);
    }
    try {
      return switch (route) {
        case SIGN_UP -> signUp(request);
        case SIGN_IN -> signIn(request);
        case REQUEST_PASSWORD_RESET -> requestPasswordReset(request);
        case RESET_PASSWORD -> resetPassword(request);
        case VERIFY_EMAIL -> verifyEmail(request);
      };
    } catch (IdentityException e) {
      Optional<java.time.Duration> retryAfter = e.retryAfter();
      String seconds = null;
      if (retryAfter.isPresent()) {
        long millis = retryAfter.get().toMillis();
        seconds = Long.toString(Math.max(0, (millis + 999) / 1000));
      }
      return error(e.code().value(), e.status(), seconds);
    }
  }

  private enum Route {
    SIGN_UP,
    SIGN_IN,
    REQUEST_PASSWORD_RESET,
    RESET_PASSWORD,
    VERIFY_EMAIL
  }

  private @Nullable Route route(String path) {
    if (servesSignUpAndSignIn() && path.equals(paths.signUp())) {
      return Route.SIGN_UP;
    }
    if (servesSignUpAndSignIn() && path.equals(paths.signIn())) {
      return Route.SIGN_IN;
    }
    if (path.equals(paths.requestPasswordReset())) {
      return Route.REQUEST_PASSWORD_RESET;
    }
    if (path.equals(paths.resetPassword())) {
      return Route.RESET_PASSWORD;
    }
    if (servesVerifyEmail() && path.equals(paths.verifyEmail())) {
      return Route.VERIFY_EMAIL;
    }
    return null;
  }

  private HttpResponse signUp(HttpRequest request) throws Exception {
    Map<String, @Nullable Object> body = readBody(request);
    Object password = body.remove("password");
    if (!(password instanceof String text) || text.isEmpty()) {
      return error("invalid_request", 400, null);
    }
    Map<String, Object> profile = new LinkedHashMap<>();
    body.forEach((name, value) -> {
      if (value != null) {
        profile.put(name, value);
      }
    });
    TUser user = service.signUp(Secret.of(text), profile);
    return Objects.requireNonNull(onAuthenticated)
        .respond(request, user, AuthenticatedAction.SIGN_UP);
  }

  private HttpResponse signIn(HttpRequest request) throws Exception {
    Map<String, @Nullable Object> body = readBody(request);
    Optional<TUser> user =
        service.signIn(text(body, "identifier"), Secret.of(text(body, "password")));
    if (user.isEmpty()) {
      return error("invalid_credentials", 401, null);
    }
    return Objects.requireNonNull(onAuthenticated)
        .respond(request, user.get(), AuthenticatedAction.SIGN_IN);
  }

  private HttpResponse requestPasswordReset(HttpRequest request) throws Exception {
    service.requestPasswordReset(text(readBody(request), "email"));
    return ok(Map.of("ok", true));
  }

  private HttpResponse resetPassword(HttpRequest request) throws Exception {
    Map<String, @Nullable Object> body = readBody(request);
    Optional<String> userId =
        service.resetPassword(text(body, "token"), Secret.of(text(body, "password")));
    return userId.isPresent() ? ok(Map.of("ok", true)) : error("invalid_token", 400, null);
  }

  private HttpResponse verifyEmail(HttpRequest request) throws Exception {
    Map<String, @Nullable Object> body = readBody(request);
    String session = Objects.requireNonNull(sessionUserId).read(request);
    VerifyEmailResult result = service.verifyEmail(text(body, "token"), session);
    return switch (result) {
      case VerifyEmailResult.Success success -> ok(Map.of("ok", true, "userId", success.userId()));
      case VerifyEmailResult.SignInRequired ignored -> error("sign_in_required", 401, null);
      case VerifyEmailResult.WrongAccount ignored -> error("wrong_account", 403, null);
      default -> error("token_" + result.status(), 400, null);
    };
  }

  /** A field as JavaScript's {@code String(body.field ?? "")} reads it. */
  private static String text(Map<String, @Nullable Object> body, String name) {
    Object value = body.get(name);
    return value == null ? "" : jsString(value);
  }

  private Map<String, @Nullable Object> readBody(HttpRequest request) {
    String contentType = request.headers().first("Content-Type").orElse("");
    byte[] bytes = request.body();
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    if (contentType.contains("application/json")) {
      Object parsed;
      try {
        parsed = Json.parse(bytes);
      } catch (RuntimeException e) {
        return out;
      }
      if (parsed instanceof Map<?, ?> fields) {
        for (Map.Entry<?, ?> entry : fields.entrySet()) {
          String name = String.valueOf(entry.getKey());
          Object value = entry.getValue();
          out.put(name, STRING_FIELDS.contains(name) && value != null ? jsString(value) : value);
        }
      }
      return out;
    }
    try {
      for (Map.Entry<String, String> pair : Form.parse(bytes).pairs()) {
        out.put(pair.getKey(), pair.getValue());
      }
    } catch (RuntimeException e) {
      return new LinkedHashMap<>();
    }
    return out;
  }

  /** A JSON value as JavaScript's {@code String()} writes it. */
  static String jsString(Object value) {
    if (value instanceof String text) {
      return text;
    }
    if (value instanceof BigDecimal decimal) {
      BigDecimal stripped = decimal.stripTrailingZeros();
      return stripped.scale() <= 0 && stripped.precision() - stripped.scale() <= 21
          ? stripped.toPlainString()
          : stripped.toString().toLowerCase(Locale.ROOT);
    }
    if (value instanceof List<?> list) {
      List<String> parts = new ArrayList<>();
      for (Object entry : list) {
        parts.add(entry == null ? "" : jsString(entry));
      }
      return String.join(",", parts);
    }
    if (value instanceof Map<?, ?>) {
      return "[object Object]";
    }
    return String.valueOf(value);
  }

  private boolean isTrustedOrigin(HttpRequest request) {
    Set<String> allowed = allowedOrigins;
    if (allowed == null || SAFE_METHODS.contains(request.method())) {
      return true;
    }
    String origin = request.headers().first("Origin").orElse(null);
    String site = request.headers().first("Sec-Fetch-Site").orElse(null);
    if (site != null && !site.isEmpty()) {
      return site.equals("same-origin")
          || site.equals("none")
          || (origin != null && !origin.isEmpty() && allowed.contains(origin));
    }
    if (origin == null || origin.isEmpty()) {
      return true;
    }
    return allowed.contains(origin) || isOwnOrigin(origin, request.uri());
  }

  private static boolean isOwnOrigin(String origin, URI request) {
    URI page;
    try {
      page = new URI(origin);
    } catch (java.net.URISyntaxException e) {
      return false;
    }
    String pageScheme = page.getScheme();
    String requestScheme = request.getScheme();
    if (pageScheme == null || requestScheme == null || page.getHost() == null) {
      return false;
    }
    pageScheme = pageScheme.toLowerCase(Locale.ROOT);
    requestScheme = requestScheme.toLowerCase(Locale.ROOT);
    if (!host(page, pageScheme).equals(host(request, requestScheme))) {
      return false;
    }
    return pageScheme.equals(requestScheme)
        || (pageScheme.equals("https") && requestScheme.equals("http"));
  }

  /** The URL's host as WHATWG writes it: lower case, with the port unless it is the default. */
  private static String host(URI uri, String scheme) {
    String host = Objects.requireNonNullElse(uri.getHost(), "").toLowerCase(Locale.ROOT);
    int port = uri.getPort();
    int defaultPort = scheme.equals("https") ? 443 : scheme.equals("http") ? 80 : -1;
    return port == -1 || port == defaultPort ? host : host + ":" + port;
  }

  private static HttpResponse ok(Map<String, Object> body) {
    return HttpResponse.of(
        200, HttpHeaders.of("Content-Type", "application/json"), Json.write(body));
  }

  private static HttpResponse error(String code, int status, @Nullable String retryAfter) {
    HttpHeaders.Builder headers = HttpHeaders.builder().add("Content-Type", "application/json");
    if (retryAfter != null) {
      headers.add("Retry-After", retryAfter);
    }
    return HttpResponse.of(status, headers.build(), Json.write(Map.of("error", code)));
  }

  @Override
  public String toString() {
    return "IdentityRoutes[paths="
        + paths
        + ", csrf="
        + (allowedOrigins != null)
        + ", maxBodyBytes="
        + maxBodyBytes
        + "]";
  }

  /**
   * Builds {@link IdentityRoutes}.
   *
   * @param <TUser> the application's user type
   */
  public static final class Builder<TUser extends IdentityUser> {
    private final IdentityService<TUser> service;
    private IdentityPaths paths = IdentityPaths.DEFAULTS;
    private boolean csrf = true;
    private final Set<String> allowedOrigins = new LinkedHashSet<>();
    private int maxBodyBytes = DEFAULT_MAX_BODY_BYTES;
    private @Nullable OnAuthenticated<TUser> onAuthenticated;
    private @Nullable SessionUserId sessionUserId;

    private Builder(IdentityService<TUser> service) {
      this.service = Objects.requireNonNull(service, "service");
    }

    /**
     * Where the routes answer.
     *
     * @param value the paths
     * @return this builder
     */
    public Builder<TUser> paths(IdentityPaths value) {
      this.paths = Objects.requireNonNull(value, "paths");
      return this;
    }

    /**
     * Starts the session after sign-up or sign-in; serves those two routes.
     *
     * @param value the hook
     * @return this builder
     */
    public Builder<TUser> onAuthenticated(OnAuthenticated<TUser> value) {
      this.onAuthenticated = Objects.requireNonNull(value, "onAuthenticated");
      return this;
    }

    /**
     * Reads the signed-in user; serves the email-verification route, which verifies a link only for
     * the account it was minted for. A live link posted with no session answers {@code 401
     * {"error":"sign_in_required"}}, and with another account's session {@code 403
     * {"error":"wrong_account"}}; both leave the link unspent.
     *
     * @param value the hook
     * @return this builder
     */
    public Builder<TUser> sessionUserId(SessionUserId value) {
      this.sessionUserId = Objects.requireNonNull(value, "sessionUserId");
      return this;
    }

    /**
     * Other origins allowed to post to the routes, as exact {@code scheme://host[:port]} strings,
     * for a sign-in form served from another origin than the routes.
     *
     * @param origins the origins
     * @return this builder
     */
    public Builder<TUser> allowedOrigins(String... origins) {
      for (String origin : origins) {
        allowedOrigins.add(Objects.requireNonNull(origin, "origin"));
      }
      return this;
    }

    /**
     * Turns the cross-site guard off. Only do this when something in front of the routes already
     * stops cross-site requests.
     *
     * @return this builder
     */
    public Builder<TUser> withoutCsrf() {
      this.csrf = false;
      return this;
    }

    /**
     * The most bytes a route reads from a request body; every route reads its body before anyone is
     * authenticated.
     *
     * @param value the limit, at least 1
     * @return this builder
     * @throws IllegalArgumentException when it is not positive
     */
    public Builder<TUser> maxBodyBytes(int value) {
      if (value < 1) {
        throw new IllegalArgumentException("maxBodyBytes must be positive");
      }
      this.maxBodyBytes = value;
      return this;
    }

    /**
     * Builds the routes.
     *
     * @return the routes
     * @throws IllegalArgumentException when two served routes share a path
     */
    public IdentityRoutes<TUser> build() {
      IdentityRoutes<TUser> routes = new IdentityRoutes<>(this);
      List<String> served = routes.servedPaths();
      if (Set.copyOf(served).size() != served.size()) {
        throw new IllegalArgumentException("two identity routes share a path: " + served);
      }
      return routes;
    }
  }
}
