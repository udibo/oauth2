package com.udibo.oauth2.bff;

import com.udibo.oauth2.AuthorizeOptions;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientToken;
import com.udibo.oauth2.CodeExchange;
import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.DpopReplayStore;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.IdTokenAudiencePolicy;
import com.udibo.oauth2.InvalidIdTokenException;
import com.udibo.oauth2.LoginContinuationOptions;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.ReturnTo;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.SessionState;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.UpstreamOAuth2Exception;
import com.udibo.oauth2.User;
import com.udibo.oauth2.VerifyIssuerOptions;
import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.internal.Base64Url;
import com.udibo.oauth2.internal.ClientAccess;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import org.jspecify.annotations.Nullable;

/**
 * The backend-for-frontend: signs a browser in with the authorization code flow, keeps its tokens
 * in a server-side session behind an {@code HttpOnly} cookie, and attaches the access token to the
 * browser's API calls. The browser never holds a token.
 *
 * <p>The handlers take and answer {@link HttpRequest} and {@link HttpResponse}, so any framework
 * can mount them; {@code udibo-oauth2-servlet} has the Servlet adapter. Mount {@link #handleLogin},
 * {@link #handleCallback}, {@link #handleLogout} and {@link #handleSession} at {@link #paths()},
 * {@link #handleBackchannel} too when back-channel logout is on, and call {@link #attachToken}
 * before forwarding an API request.
 *
 * <p>The handlers throw {@link OAuth2Exception} for a failure the adapter answers as an error
 * response, and {@link InterruptedException} when the thread is interrupted. Token refreshes run on
 * the request's own thread; concurrent requests for one session share one refresh.
 */
public final class Bff {
  /** How long a pending sign-in's state stays in the browser: 10 minutes. */
  public static final Duration DEFAULT_LOGIN_STATE_TTL = Duration.ofMinutes(10);

  /** How long before the access token expires the BFF refreshes it: 30 seconds. */
  public static final Duration DEFAULT_REFRESH_SKEW = Duration.ofSeconds(30);

  private static final System.Logger LOG = System.getLogger("com.udibo.oauth2.bff");
  private static final int MAX_SESSION_COOKIE_NAME_VALUE_BYTES = 3900;
  private static final int MAX_PENDING_LOGIN_STATES = 3;
  private static final String LOGIN_STATE_SEPARATOR = ".";
  private static final String LOGIN_STATE_SESSION_PREFIX = "s";
  private static final int MAX_RECORDED_SESSION_ID_LENGTH = 512;
  private static final int MAX_ROTATED_COOKIE_HOPS = 4;
  private static final long MAX_SAFE_INTEGER = 9_007_199_254_740_991L;

  // The pending sign-in is bound to this browser by the login-state cookie, which holds a digest
  // of each state the browser started; the 256-bit state names the record.
  private static final Secret BROWSER_BINDING = Secret.of("udibo:oauth2:bff:login-state-cookie");

  static final List<String> RESERVED_AUTHORIZE_PARAMS =
      List.of(
          "response_type",
          "client_id",
          "redirect_uri",
          "state",
          "code_challenge",
          "code_challenge_method",
          "nonce",
          "request",
          "request_uri",
          "response_mode");

  private static final Set<String> AUTHORIZATION_RESPONSE_ERRORS =
      Set.of(
          "invalid_request",
          "unauthorized_client",
          "access_denied",
          "unsupported_response_type",
          "invalid_scope",
          "server_error",
          "temporarily_unavailable",
          "invalid_target",
          "interaction_required",
          "login_required",
          "account_selection_required",
          "consent_required",
          "invalid_request_uri",
          "invalid_request_object",
          "request_not_supported",
          "request_uri_not_supported",
          "registration_not_supported");

  private static final String AUTHORIZATION_REFUSED =
      "the authorization server refused the sign-in";

  private final DirectClient client;
  private final @Nullable String redirectUri;
  private final @Nullable ResolveOrigin resolveOrigin;
  private final SessionStore store;
  private final AuthRequestStorageFactory authRequests;
  private final BffPaths paths;
  private final String cookieName;
  private final CookieAttributes cookie;
  private final @Nullable Duration cookieMaxAge;
  private final String loginStateCookieName;
  private final CookieAttributes loginState;
  private final Duration loginStateTtl;
  private final Duration sessionMaxAge;
  private final SessionMode sessionMode;
  private final @Nullable CsrfOptions csrf;
  private final Map<String, String> fixedParams;
  private final List<String> forwardedParams;
  private final @Nullable Long pinnedMaxAge;
  private final boolean scopeForwarded;
  private final @Nullable String scope;
  private final String defaultReturnTo;
  private final int maxReturnToLength;
  private final @Nullable ResolveUser resolveUser;
  private final @Nullable OnCallbackError onCallbackError;
  private final boolean rpInitiatedLogout;
  private final @Nullable BackchannelLogout backchannel;
  private final Duration refreshSkew;
  private final @Nullable RotatedCookies rotated;
  private final boolean statelessStore;
  private final Clock clock;
  private final ConcurrentHashMap<String, CompletableFuture<Refreshed>> refreshes =
      new ConcurrentHashMap<>();
  private final AtomicBoolean warnedLogoutIsLocalOnly = new AtomicBoolean();
  private final AtomicBoolean warnedNoRefreshLock = new AtomicBoolean();

  private Bff(Builder b, Config c) {
    this.client = b.client;
    this.redirectUri = b.redirectUri;
    this.resolveOrigin = b.resolveOrigin;
    this.store = b.store;
    this.authRequests = b.authRequests;
    this.paths = c.paths;
    this.cookieName = c.cookieName;
    this.cookie = c.cookie;
    this.cookieMaxAge = c.cookieMaxAge;
    this.loginStateCookieName = c.loginStateCookieName;
    this.loginState = c.loginState;
    this.loginStateTtl = b.loginStateTtl;
    this.sessionMaxAge = b.sessionMaxAge;
    this.sessionMode = b.sessionMode;
    this.csrf =
        b.csrf.enabled()
            ? b.csrf.withHeaderName(b.csrf.headerName().toLowerCase(Locale.ROOT))
            : null;
    this.fixedParams = Map.copyOf(b.extraParams);
    this.forwardedParams = List.copyOf(b.forwardedParams);
    this.pinnedMaxAge = c.pinnedMaxAge;
    this.scopeForwarded = c.scopeForwarded;
    this.scope = b.scope;
    this.defaultReturnTo = b.defaultReturnTo;
    this.maxReturnToLength = b.maxReturnToLength == null ? Integer.MAX_VALUE : b.maxReturnToLength;
    this.resolveUser = b.resolveUser;
    this.onCallbackError = b.onCallbackError;
    this.rpInitiatedLogout = b.rpInitiatedLogout;
    this.backchannel = b.backchannel;
    this.refreshSkew = b.refreshSkew;
    RotatedCookieGrace grace = b.rotatedCookieGrace;
    this.rotated =
        grace == null ? null : new RotatedCookies(grace.ttl(), grace.maxEntries(), b.clock);
    this.statelessStore = b.store.keepsSessionInCookie();
    this.clock = b.clock;
  }

  /**
   * Starts a BFF.
   *
   * @param client the client that signs users in; without DPoP, and with an issuer so its ID tokens
   *     are verified
   * @param redirectUri the absolute URL of the callback route, registered with the authorization
   *     server
   * @param sessionStore where sessions live
   * @param authRequestStorage where pending sign-ins live
   * @return the builder
   */
  public static Builder builder(
      DirectClient client,
      String redirectUri,
      SessionStore sessionStore,
      AuthRequestStorageFactory authRequestStorage) {
    return new Builder(
        client,
        Objects.requireNonNull(redirectUri, "redirectUri"),
        sessionStore,
        authRequestStorage);
  }

  /**
   * Starts configuring a BFF that derives its redirect URI per request: the origin {@link
   * Builder#resolveOrigin} names, else the request's own, followed by the callback path. The same
   * value is sent at sign-in and at the code exchange. Behind a TLS-terminating proxy the request
   * reports {@code http}, so set {@link Builder#resolveOrigin} there.
   *
   * @param client the client that signs users in; it must have an issuer, so ID tokens can be
   *     verified
   * @param sessionStore where sessions live
   * @param authRequestStorage where pending sign-ins live
   * @return the builder
   */
  public static Builder builder(
      DirectClient client,
      SessionStore sessionStore,
      AuthRequestStorageFactory authRequestStorage) {
    return new Builder(client, null, sessionStore, authRequestStorage);
  }

  /** Configures a {@link Bff}. Every setting has a default but the four {@link #builder} takes. */
  public static final class Builder {
    private final DirectClient client;
    private final @Nullable String redirectUri;
    private @Nullable ResolveOrigin resolveOrigin;
    private final SessionStore store;
    private final AuthRequestStorageFactory authRequests;
    private Duration sessionMaxAge = SessionStore.DEFAULT_SESSION_MAX_AGE;
    private Duration loginStateTtl = DEFAULT_LOGIN_STATE_TTL;
    private SessionMode sessionMode = SessionMode.OWN;
    private BffCookieOptions cookie = BffCookieOptions.DEFAULTS;
    private CsrfOptions csrf = CsrfOptions.DEFAULTS;
    private boolean rpInitiatedLogout;
    private @Nullable BackchannelLogout backchannel;
    private BffPaths paths = BffPaths.DEFAULTS;
    private @Nullable String scope;
    private final Map<String, String> extraParams = new LinkedHashMap<>();
    private final List<String> forwardedParams = new ArrayList<>();
    private String defaultReturnTo = "/";
    private @Nullable Integer maxReturnToLength = ReturnTo.DEFAULT_MAX_LENGTH;
    private @Nullable ResolveUser resolveUser;
    private @Nullable OnCallbackError onCallbackError;
    private Duration refreshSkew = DEFAULT_REFRESH_SKEW;
    private @Nullable RotatedCookieGrace rotatedCookieGrace = RotatedCookieGrace.DEFAULTS;
    private Clock clock = Clock.systemUTC();

    private Builder(
        DirectClient client,
        @Nullable String redirectUri,
        SessionStore store,
        AuthRequestStorageFactory authRequests) {
      this.client = Objects.requireNonNull(client, "client");
      this.redirectUri = redirectUri;
      this.store = Objects.requireNonNull(store, "sessionStore");
      this.authRequests = Objects.requireNonNull(authRequests, "authRequestStorage");
    }

    /**
     * How long a session lasts from sign-in, in {@link SessionMode#OWN}; 14 days by default.
     *
     * @param maxAge the lifetime
     * @return this builder
     */
    public Builder sessionMaxAge(Duration maxAge) {
      this.sessionMaxAge = Objects.requireNonNull(maxAge, "maxAge");
      return this;
    }

    /**
     * How long a pending sign-in's state stays in the browser; {@link #DEFAULT_LOGIN_STATE_TTL} by
     * default.
     *
     * @param ttl the lifetime
     * @return this builder
     */
    public Builder loginStateTtl(Duration ttl) {
      this.loginStateTtl = Objects.requireNonNull(ttl, "ttl");
      return this;
    }

    /**
     * Who owns the session; {@link SessionMode#OWN} by default.
     *
     * @param mode the mode
     * @return this builder
     */
    public Builder sessionMode(SessionMode mode) {
      this.sessionMode = Objects.requireNonNull(mode, "mode");
      return this;
    }

    /**
     * The session cookie's attributes.
     *
     * @param cookie the attributes
     * @return this builder
     */
    public Builder cookie(BffCookieOptions cookie) {
      this.cookie = Objects.requireNonNull(cookie, "cookie");
      return this;
    }

    /**
     * The CSRF guard; on by default.
     *
     * @param csrf the guard
     * @return this builder
     */
    public Builder csrf(CsrfOptions csrf) {
      this.csrf = Objects.requireNonNull(csrf, "csrf");
      return this;
    }

    /**
     * Whether logout also ends the session at the authorization server, through its end-session
     * endpoint; off by default.
     *
     * @param enabled whether to redirect there
     * @return this builder
     */
    public Builder rpInitiatedLogout(boolean enabled) {
      this.rpInitiatedLogout = enabled;
      return this;
    }

    /**
     * Turns on the back-channel logout receiver.
     *
     * @param backchannel the receiver's settings
     * @return this builder
     */
    public Builder backchannelLogout(BackchannelLogout backchannel) {
      this.backchannel = Objects.requireNonNull(backchannel, "backchannel");
      return this;
    }

    /**
     * The routes' paths.
     *
     * @param paths the paths
     * @return this builder
     */
    public Builder paths(BffPaths paths) {
      this.paths = Objects.requireNonNull(paths, "paths");
      return this;
    }

    /**
     * The scope every sign-in requests.
     *
     * @param scope the space-separated scope
     * @return this builder
     */
    public Builder scope(String scope) {
      this.scope = Objects.requireNonNull(scope, "scope");
      return this;
    }

    /**
     * Pins an authorize parameter on every sign-in, such as {@code prompt}, {@code acr_values} or
     * {@code max_age}.
     *
     * @param name the parameter
     * @param value its value
     * @return this builder
     */
    public Builder extraParam(String name, String value) {
      extraParams.put(Objects.requireNonNull(name, "name"), Objects.requireNonNull(value, "value"));
      return this;
    }

    /**
     * Lets the browser choose an authorize parameter: the login route's query parameter of this
     * name is forwarded.
     *
     * @param name the parameter
     * @return this builder
     */
    public Builder forwardedParam(String name) {
      forwardedParams.add(Objects.requireNonNull(name, "name"));
      return this;
    }

    /**
     * Where the browser lands when {@code return_to} is missing or unsafe; {@code /} by default.
     * Trusted configuration: it is used verbatim.
     *
     * @param returnTo the fallback
     * @return this builder
     */
    public Builder defaultReturnTo(String returnTo) {
      this.defaultReturnTo = Objects.requireNonNull(returnTo, "returnTo");
      return this;
    }

    /**
     * The longest {@code return_to} accepted, in UTF-16 code units; {@link
     * ReturnTo#DEFAULT_MAX_LENGTH} by default, {@code null} for no limit.
     *
     * @param max the limit, at least 1, or {@code null}
     * @return this builder
     */
    public Builder maxReturnToLength(@Nullable Integer max) {
      this.maxReturnToLength = max;
      return this;
    }

    /**
     * Chooses the user a new session records; by default the verified ID token's claims.
     *
     * @param resolve the hook
     * @return this builder
     */
    public Builder resolveUser(ResolveUser resolve) {
      this.resolveUser = Objects.requireNonNull(resolve, "resolve");
      return this;
    }

    /**
     * Answers a failed callback; by default {@code 400} with the error's JSON.
     *
     * @param hook the hook
     * @return this builder
     */
    public Builder onCallbackError(OnCallbackError hook) {
      this.onCallbackError = Objects.requireNonNull(hook, "hook");
      return this;
    }

    /**
     * Names the origin each request reached, for one BFF serving several origins: sign-in, the
     * callback, refreshes and the post-logout redirect then use that origin. See {@link
     * ResolveOrigin}.
     *
     * @param resolve answers the trusted origin for a request, or {@code null} for the BFF's own
     * @return this builder
     */
    public Builder resolveOrigin(ResolveOrigin resolve) {
      this.resolveOrigin = Objects.requireNonNull(resolve, "resolve");
      return this;
    }

    /**
     * How long before the access token expires a request refreshes it; {@link
     * #DEFAULT_REFRESH_SKEW} by default.
     *
     * @param skew the margin
     * @return this builder
     */
    public Builder refreshSkew(Duration skew) {
      this.refreshSkew = Objects.requireNonNull(skew, "skew");
      return this;
    }

    /**
     * How long a rotated cookie leads to its successor, or {@code null} to turn that off.
     *
     * @param grace the grace period
     * @return this builder
     */
    public Builder rotatedCookieGrace(@Nullable RotatedCookieGrace grace) {
      this.rotatedCookieGrace = grace;
      return this;
    }

    /**
     * The clock for session age, token expiry and cookie lifetimes.
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock");
      return this;
    }

    /**
     * Checks the configuration and builds the BFF.
     *
     * @return the BFF
     * @throws IllegalArgumentException when the configuration cannot work, with the reason
     */
    public Bff build() {
      return new Bff(this, Config.resolve(this));
    }
  }

  /** The settings {@link Builder#build} derives and checks. */
  private record Config(
      BffPaths paths,
      String cookieName,
      CookieAttributes cookie,
      @Nullable Duration cookieMaxAge,
      String loginStateCookieName,
      CookieAttributes loginState,
      @Nullable Long pinnedMaxAge,
      boolean scopeForwarded) {
    static Config resolve(Builder b) {
      if (b.client.usesDpop()) {
        throw new IllegalArgumentException(
            "the BFF needs a client without DPoP: the browser never holds the BFF's tokens, so the"
                + " session cookie already constrains who can use them, and the BFF sends its"
                + " tokens as bearer tokens");
      }
      if (b.client.issuer() == null) {
        throw new IllegalArgumentException(
            "the BFF signs users in with ID tokens, which must be verified: build its client with"
                + " an issuer");
      }
      if (b.redirectUri != null) {
        checkRedirectUri(b.redirectUri);
      }
      BffPaths paths = resolvePaths(b.paths, b.backchannel != null);
      CookieOptions options = b.cookie.cookie();
      SameSite sameSite = options.sameSite() == null ? SameSite.LAX : options.sameSite();
      CookieAttributes resolved = CookieAttributes.resolve(options, sameSite);
      Boolean httpOnly = b.cookie.httpOnly();
      CookieAttributes cookie =
          new CookieAttributes(
              resolved.secure(),
              resolved.path(),
              resolved.domain(),
              resolved.sameSite(),
              httpOnly == null || httpOnly);
      String cookieName =
          cookie.resolveName(options, "oauth2_session", "the session would silently never persist");
      CookieAttributes login = CookieAttributes.resolve(options, SameSite.LAX);
      CookieAttributes loginState =
          new CookieAttributes(login.secure(), login.path(), login.domain(), SameSite.LAX, true);
      String loginStateCookieName =
          loginState.resolveName(
              options.withName(null).withSameSite(null),
              "oauth2_login_state",
              "every sign-in would fail at the callback");
      positive("loginStateTtl", b.loginStateTtl);
      positive("sessionMaxAge", b.sessionMaxAge);
      if (b.maxReturnToLength != null && b.maxReturnToLength < 1) {
        throw new IllegalArgumentException("maxReturnToLength must be at least 1");
      }
      Duration storeMaxAge = SessionStore.maxAgeOf(b.store).orElse(null);
      if (storeMaxAge != null && !storeMaxAge.isPositive()) {
        throw new IllegalArgumentException(
            "the session store reports a max age of zero, so no session would ever read");
      }
      Duration cookieMaxAge =
          switch (b.cookie.maxAge()) {
            case CookieMaxAge.Session session -> null;
            case CookieMaxAge.Fixed fixed -> positive("cookie maxAge", fixed.maxAge());
            case null -> b.sessionMode == SessionMode.OWN ? b.sessionMaxAge : null;
          };
      if (b.sessionMode == SessionMode.OWN && cookieMaxAge != null) {
        Duration sessionAge =
            storeMaxAge != null && storeMaxAge.compareTo(b.sessionMaxAge) > 0
                ? storeMaxAge
                : b.sessionMaxAge;
        long cookieSeconds = ceilSeconds(cookieMaxAge);
        long sessionSeconds = ceilSeconds(sessionAge);
        if (cookieSeconds < sessionSeconds) {
          String fix =
              storeMaxAge != null && storeMaxAge.compareTo(b.sessionMaxAge) > 0
                  ? "Set sessionMaxAge to "
                      + sessionSeconds
                      + "s so it matches the session store's max age, or lower that max age."
                  : "Raise the cookie's maxAge, lower sessionMaxAge (and the store's max age) to"
                      + " match, or use CookieMaxAge.session() for a deliberately ephemeral"
                      + " cookie.";
          throw new IllegalArgumentException(
              "the session cookie's Max-Age ("
                  + cookieSeconds
                  + "s) is shorter than the session lifetime ("
                  + sessionSeconds
                  + "s): the browser drops the cookie while the session stays active and listed,"
                  + " so the user is signed out with no way to reach the session they still have. "
                  + fix);
        }
      }
      if (b.backchannel != null && !(b.store instanceof BackchannelLogoutStore)) {
        throw new IllegalArgumentException(
            "backchannel logout requires a session store that is a BackchannelLogoutStore (a"
                + " stateful store); the stateless EncryptedCookieSessionStore cannot enumerate"
                + " sessions");
      }
      RotatedCookieGrace grace = b.rotatedCookieGrace;
      if (grace != null) {
        positive("rotatedCookieGrace ttl", grace.ttl());
        if (grace.maxEntries() < 1) {
          throw new IllegalArgumentException("rotatedCookieGrace maxEntries must be at least 1");
        }
      }
      if (b.refreshSkew.isNegative()) {
        throw new IllegalArgumentException("refreshSkew must not be negative");
      }
      Long maxAge = null;
      Map<String, String> pinnedByFolded = new HashMap<>();
      for (Map.Entry<String, String> entry : b.extraParams.entrySet()) {
        String name = entry.getKey();
        String value = entry.getValue();
        checkParamName("extraParams", name);
        String folded = name.toLowerCase(Locale.ROOT);
        if (folded.equals("scope") && b.scope != null) {
          throw new IllegalArgumentException(
              "extraParams may not set \""
                  + name
                  + "\" while the BFF's scope is set: both fix the scope every authorize request"
                  + " carries. Keep scope, which is also the value the login flow records as the"
                  + " scope it requested.");
        }
        if (folded.equals("max_age") && !value.isEmpty()) {
          long seconds = maxAgeSeconds(name, value);
          maxAge = maxAge == null ? seconds : Math.min(maxAge, seconds);
        }
        pinnedByFolded.put(folded, name);
      }
      for (String name : b.forwardedParams) {
        checkParamName("forwardedParams", name);
        String folded = name.toLowerCase(Locale.ROOT);
        if (folded.equals("acr_values") || folded.equals("max_age")) {
          throw new IllegalArgumentException(
              "forwardedParams may not name the authentication control \""
                  + name
                  + "\"; pin it in extraParams so the server chooses the assurance and freshness"
                  + " requirements");
        }
        String pinned = pinnedByFolded.get(folded);
        if (pinned != null) {
          throw new IllegalArgumentException(
              "forwardedParams may not list \""
                  + name
                  + "\" while extraParams sets \""
                  + pinned
                  + "\": one pins the value every authorize request carries and the other lets"
                  + " the browser choose it. Names are compared case-insensitively.");
        }
      }
      boolean scopeForwarded =
          b.forwardedParams.stream().anyMatch(name -> name.equalsIgnoreCase("scope"));
      return new Config(
          paths,
          cookieName,
          cookie,
          cookieMaxAge,
          loginStateCookieName,
          loginState,
          maxAge,
          scopeForwarded);
    }
  }

  private static void checkRedirectUri(String redirectUri) {
    URI uri;
    try {
      uri = new URI(redirectUri);
    } catch (URISyntaxException e) {
      throw new IllegalArgumentException("the redirect URI is not a URL", e);
    }
    String scheme = uri.getScheme();
    if (scheme == null
        || !(scheme.equalsIgnoreCase("https") || scheme.equalsIgnoreCase("http"))
        || uri.getRawAuthority() == null
        || uri.getRawFragment() != null) {
      throw new IllegalArgumentException(
          "the redirect URI must be an absolute http or https URL without a fragment");
    }
  }

  private static long maxAgeSeconds(String name, String value) {
    if (!value.chars().allMatch(c -> c >= '0' && c <= '9')
        || value.length() > 16
        || Long.parseLong(value) > MAX_SAFE_INTEGER) {
      throw new IllegalArgumentException(
          "extraParams pins \""
              + name
              + "\" to \""
              + value
              + "\", which is not a non-negative integer number of seconds; the callback could"
              + " not check the ID token's auth_time against it");
    }
    return Long.parseLong(value);
  }

  private static void checkParamName(String option, String name) {
    boolean wellFormed =
        !name.isEmpty()
            && name.chars()
                .allMatch(c ->
                    (c >= 'a' && c <= 'z')
                        || (c >= 'A' && c <= 'Z')
                        || (c >= '0' && c <= '9')
                        || c == '_'
                        || c == '-');
    if (!wellFormed) {
      throw new IllegalArgumentException(
          option
              + " may not use \""
              + name
              + "\" as an authorize-parameter name: a name is letters, digits, `_` and `-` only,"
              + " the names the client accepts at sign-in");
    }
    String folded = name.toLowerCase(Locale.ROOT);
    if (RESERVED_AUTHORIZE_PARAMS.contains(folded) || folded.equals("dpop_jkt")) {
      throw new IllegalArgumentException(
          option
              + " may not name the authorize parameter \""
              + name
              + "\". The login flow reserves "
              + String.join(", ", RESERVED_AUTHORIZE_PARAMS)
              + " and dpop_jkt, and must be the only source of their values. None of them has a"
              + " supported override.");
    }
  }

  private static long ceilSeconds(Duration duration) {
    return duration.toSeconds() + (duration.toNanosPart() > 0 ? 1 : 0);
  }

  private static Duration positive(String field, Duration duration) {
    if (!duration.isPositive()) {
      throw new IllegalArgumentException(field + " must be longer than zero");
    }
    if (duration.compareTo(CookieJar.MAX_COOKIE_AGE) > 0) {
      throw new IllegalArgumentException(
          field + " must not exceed 400 days: browsers cap cookie lifetimes there");
    }
    return duration;
  }

  private static BffPaths resolvePaths(BffPaths paths, boolean backchannelMounted) {
    String basePath = paths.basePath();
    while (basePath.endsWith("/")) {
      basePath = basePath.substring(0, basePath.length() - 1);
    }
    BffPaths resolved = paths.withBasePath(basePath);
    if (!basePath.isEmpty() && !basePath.startsWith("/")) {
      throw new IllegalArgumentException("BFF path basePath must start with \"/\" (or be \"\")");
    }
    List<Map.Entry<String, String>> mounted = new ArrayList<>();
    mounted.add(Map.entry("login", resolved.login()));
    mounted.add(Map.entry("callback", resolved.callback()));
    mounted.add(Map.entry("logout", resolved.logout()));
    mounted.add(Map.entry("session", resolved.session()));
    if (backchannelMounted) {
      mounted.add(Map.entry("backchannel", resolved.backchannel()));
    }
    for (int i = 0; i < mounted.size(); i++) {
      String name = mounted.get(i).getKey();
      String path = mounted.get(i).getValue();
      if (!path.startsWith("/")) {
        throw new IllegalArgumentException("BFF path " + name + " must start with \"/\"");
      }
      for (int j = 0; j < i; j++) {
        if (trimSlashes(mounted.get(j).getValue()).equals(trimSlashes(path))) {
          throw new IllegalArgumentException(
              "BFF path " + name + " repeats the path of another route");
        }
      }
    }
    if (basePath.isEmpty()) {
      return resolved;
    }
    String prefix = basePath + "/";
    List<String> stray = new ArrayList<>();
    for (Map.Entry<String, String> route : mounted) {
      if (!route.getValue().startsWith(prefix)) {
        stray.add(route.getKey() + " (\"" + route.getValue() + "\")");
      }
    }
    if (!stray.isEmpty()) {
      throw new IllegalArgumentException(
          "BFF paths must sit under basePath \""
              + basePath
              + "\", but "
              + String.join(", ", stray)
              + (stray.size() == 1 ? " does" : " do")
              + " not. Adapters strip the base to mount each handler while loginContinuation and"
              + " the session probe's logoutUrl hand out the unstripped paths, so a stray path is"
              + " served at one URL and advertised at another. Move it under \""
              + basePath
              + "/\", or set basePath to \"\" to mount every path verbatim.");
    }
    return resolved;
  }

  private static String trimSlashes(String path) {
    String trimmed = path;
    while (trimmed.endsWith("/")) {
      trimmed = trimmed.substring(0, trimmed.length() - 1);
    }
    return trimmed;
  }

  // ---------------------------------------------------------------------------------------------
  // Accessors

  /**
   * The session cookie's name.
   *
   * @return the name
   */
  public String cookieName() {
    return cookieName;
  }

  /**
   * The pending sign-in state cookie's name.
   *
   * @return the name
   */
  public String loginStateCookieName() {
    return loginStateCookieName;
  }

  /**
   * The CSRF header, lower-cased, when the guard is on.
   *
   * @return the header name
   */
  public Optional<String> csrfHeaderName() {
    return csrf == null ? Optional.empty() : Optional.of(csrf.headerName());
  }

  /**
   * The session store.
   *
   * @return the store
   */
  public SessionStore sessionStore() {
    return store;
  }

  /**
   * The BFF's clock.
   *
   * @return the clock
   */
  public Clock clock() {
    return clock;
  }

  /**
   * The routes' paths, with the base path's trailing slashes removed.
   *
   * @return the paths
   */
  public BffPaths paths() {
    return paths;
  }

  /**
   * Whether the back-channel logout receiver is on.
   *
   * @return whether {@link #handleBackchannel} serves logout tokens
   */
  public boolean hasBackchannelLogout() {
    return backchannel != null;
  }

  /**
   * The back-channel receiver's body cap, when it is on.
   *
   * @return the cap
   */
  public OptionalInt backchannelMaxBodyBytes() {
    return backchannel == null ? OptionalInt.empty() : OptionalInt.of(backchannel.maxBodyBytes());
  }

  /**
   * The URL that starts or resumes sign-in toward {@code returnTo}, for an application that owns
   * its login page: {@link ReturnTo#loginContinuation} with this BFF's login path, fallback and
   * limit, and the client's authorization endpoint.
   *
   * @param returnTo the destination, or {@code null}
   * @return the URL
   */
  public String loginContinuation(@Nullable String returnTo) {
    return ReturnTo.loginContinuation(
        returnTo,
        new LoginContinuationOptions(
            client.authorizationEndpoint(), paths.login(), defaultReturnTo, maxReturnToLength));
  }

  /**
   * A proxy that forwards the browser's API calls to {@code target} with the session's access
   * token.
   *
   * @param target the upstream base URL, such as {@code https://api.example/v1}
   * @param options the proxy's settings
   * @return the proxy
   * @throws IllegalArgumentException when the target is not an absolute http or https URL, or a
   *     forwarded header name is not a header name
   */
  public BffProxy proxy(String target, ProxyOptions options) {
    return new BffProxy(this, target, options);
  }

  // ---------------------------------------------------------------------------------------------
  // Login

  /**
   * Starts a sign-in: records a pending request and redirects the browser to the authorization
   * endpoint. {@code return_to} in the query names where the browser lands afterwards.
   *
   * @param request the request
   * @return a {@code 302} to the authorization endpoint
   * @throws OAuth2Exception {@code server_error} when the sign-in cannot start; the authorization
   *     server's own error text is never relayed
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse handleLogin(HttpRequest request) throws InterruptedException {
    CookieJar jar = CookieJar.fromHeaders(request.headers());
    Map<String, String> query = firstValues(request.uri().getRawQuery());
    String returnTo = safeReturnTo(query.get("return_to"));
    String origin = originOverride(request);
    AuthorizeOptions.Builder options =
        AuthorizeOptions.builder(redirectUriFor(request, origin)).returnTo(returnTo);
    if (origin != null) {
      options.origin(origin);
    }
    String requestedScope = scope;
    List<Map.Entry<String, String>> params = new ArrayList<>(fixedParams.entrySet());
    for (String name : forwardedParams) {
      String value = query.get(name);
      if (value != null) {
        params.add(Map.entry(name, value));
      }
    }
    for (Map.Entry<String, String> param : params) {
      String folded = param.getKey().toLowerCase(Locale.ROOT);
      if (folded.equals("scope")) {
        if (!param.getValue().isEmpty()) {
          requestedScope = param.getValue();
        }
      } else if (!folded.equals("max_age")) {
        options.param(param.getKey(), param.getValue());
      }
    }
    if (pinnedMaxAge != null) {
      options.maxAge(pinnedMaxAge);
    }
    options.scopeForwarded(scopeForwarded);
    Secret replaces = sessionToReplace(jar);
    if (replaces != null) {
      options.replacesSession(replaces);
    }
    String url;
    try {
      if (requestedScope != null) {
        options.scope(Scope.parse(requestedScope));
      }
      url = client.authorize(authRequests.forRequest(jar), BROWSER_BINDING, options.build());
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      throw OAuth2Exception.from(e);
    }
    String state = firstValues(URI.create(url).getRawQuery()).get("state");
    LoginState current = readLoginState(jar);
    List<String> hashes = new ArrayList<>(current.hashes());
    hashes.add(Crypto.sha256Hex(Objects.requireNonNull(state, "the authorization URL's state")));
    writeLoginState(jar, new LoginState(hashes, current.session()));
    return finish(jar, noStore(redirect(url, 302)));
  }

  // ---------------------------------------------------------------------------------------------
  // Callback

  /**
   * Completes a sign-in: checks the response came back to the browser that started it, redeems the
   * code, verifies the ID token and creates the session. A failure answers through the {@link
   * OnCallbackError} hook, else {@code 400} with fixed error text.
   *
   * @param request the request to the redirect URI
   * @return a {@code 302} to the sign-in's {@code return_to}, or the failure's response
   * @throws OAuth2Exception when the failure hook fails
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse handleCallback(HttpRequest request) throws InterruptedException {
    CookieJar jar = CookieJar.fromHeaders(request.headers());
    String rawQuery = request.uri().getRawQuery();
    String origin = originOverride(request);
    BffCallbackError failure = issuerRefusal(rawQuery, origin);
    if (failure == null) {
      try {
        String target =
            completeCallback(
                jar, rawQuery == null ? "" : rawQuery, redirectUriFor(request, origin), origin);
        return finish(jar, noStore(redirect(target, 302)));
      } catch (CallbackFailure e) {
        failure = e.error;
      }
    }
    HttpResponse response;
    if (onCallbackError != null) {
      try {
        response = onCallbackError.onCallbackError(request, failure);
      } catch (InterruptedException e) {
        throw e;
      } catch (Exception e) {
        throw OAuth2Exception.from(e);
      }
    } else {
      Map<String, @Nullable Object> body = new LinkedHashMap<>();
      body.put("error", failure.error());
      body.put("error_description", failure.errorDescription());
      response = json(400, body);
    }
    return finish(jar, noStore(response));
  }

  /** A callback that ends in {@link BffCallbackError}. */
  private static final class CallbackFailure extends Exception {
    private static final long serialVersionUID = 1L;

    /** The failure. */
    private final transient BffCallbackError error;

    CallbackFailure(BffCallbackError error) {
      super(error.error(), null, false, false);
      this.error = error;
    }
  }

  private static CallbackFailure refusal(String error, String description) {
    return new CallbackFailure(new BffCallbackError(error, description, null));
  }

  private @Nullable BffCallbackError issuerRefusal(
      @Nullable String rawQuery, @Nullable String origin) throws InterruptedException {
    List<String> iss = new ArrayList<>();
    for (Map.Entry<String, String> pair : ProxyUrl.formParse(rawQuery == null ? "" : rawQuery)) {
      if (pair.getKey().equals("iss")) {
        iss.add(pair.getValue());
      }
    }
    try {
      String problem = ClientAccess.issuerProblem(client, iss, origin);
      return problem == null ? null : new BffCallbackError("invalid_request", problem, null);
    } catch (UpstreamOAuth2Exception e) {
      return new BffCallbackError(
          e.code() == ErrorCode.Standard.TEMPORARILY_UNAVAILABLE
              ? "temporarily_unavailable"
              : "server_error",
          "the authorization response issuer could not be checked",
          e);
    }
  }

  private String completeCallback(
      CookieJar jar, String rawQuery, String redirect, @Nullable String origin)
      throws CallbackFailure, InterruptedException {
    Map<String, String> query = firstValues(rawQuery);
    String error = query.get("error");
    if (error != null && !error.isEmpty()) {
      throw refusal(
          AUTHORIZATION_RESPONSE_ERRORS.contains(error) ? error : "invalid_request",
          AUTHORIZATION_REFUSED);
    }
    String code = query.get("code");
    String state = query.get("state");
    if (code == null || code.isEmpty() || state == null || state.isEmpty()) {
      throw refusal("invalid_request", "missing code/state");
    }
    LoginState pending = readLoginState(jar);
    String hash = Crypto.sha256Hex(state);
    int matched = -1;
    for (int i = 0; i < pending.hashes().size(); i++) {
      if (Crypto.timingSafeEqual(pending.hashes().get(i), hash) && matched < 0) {
        matched = i;
      }
    }
    if (matched < 0) {
      throw refusal("invalid_request", "state was not started in this browser");
    }
    List<String> stillPending = new ArrayList<>(pending.hashes());
    stillPending.remove(matched);
    String[] recordedSession = {pending.session()};
    try {
      String returnTo = signIn(jar, rawQuery, redirect, origin, pending, recordedSession);
      return safeReturnTo(returnTo);
    } finally {
      writeLoginState(jar, new LoginState(stillPending, recordedSession[0]));
    }
  }

  /** The callback URL: the redirect URI with the query the browser brought back. */
  private static String callbackUrl(String redirect, String rawQuery) {
    int cut = redirect.indexOf('?');
    return (cut < 0 ? redirect : redirect.substring(0, cut)) + "?" + rawQuery;
  }

  private @Nullable String signIn(
      CookieJar jar,
      String rawQuery,
      String redirect,
      @Nullable String origin,
      LoginState pending,
      @Nullable String[] recordedSession)
      throws CallbackFailure, InterruptedException {
    CodeExchange exchanged;
    Map<String, @Nullable Object> claims = null;
    try {
      exchanged =
          client.callback(
              authRequests.forRequest(jar),
              BROWSER_BINDING,
              redirect,
              callbackUrl(redirect, rawQuery),
              new VerifyIssuerOptions(origin));
      Secret idToken = exchanged.token().idToken();
      if (idToken != null) {
        claims =
            client.verifyIdToken(
                exchanged.token(),
                null,
                IdTokenAudiencePolicy.SOLE_AUDIENCE,
                new VerifyIssuerOptions(origin));
      }
    } catch (InterruptedException e) {
      throw e;
    } catch (InvalidIdTokenException e) {
      if (e.reason() == InvalidIdTokenException.Reason.AUTHENTICATION_AGE) {
        throw new CallbackFailure(
            new BffCallbackError(
                "login_required",
                "the ID token's auth_time does not satisfy the max_age this sign-in requested",
                e));
      }
      throw exchangeFailed(e);
    } catch (Exception e) {
      throw exchangeFailed(e);
    }
    Map<String, @Nullable Object> user = claims;
    String sid = claims != null && claims.get("sid") instanceof String s ? s : null;
    String sub = claims != null && claims.get("sub") instanceof String s ? s : null;
    String iss = claims != null && claims.get("iss") instanceof String s ? s : null;
    try {
      if (resolveUser != null) {
        user = resolveUser.resolveUser(exchanged.token(), claims);
      }
      Instant now = clock.instant();
      SessionData data = new SessionData(exchanged.token(), user, sid, sub, iss, now, now);
      String inbound = nonEmpty(jar.get(cookieName));
      String existing = sessionMode == SessionMode.SHARED ? inbound : null;
      if (existing == null) {
        List<String> replaced = new ArrayList<>();
        Secret replaces = exchanged.replacesSession();
        List<@Nullable String> candidates = new ArrayList<>();
        candidates.add(inbound);
        candidates.add(replaces == null ? null : replaces.expose());
        candidates.add(sessionMode == SessionMode.OWN ? pending.session() : null);
        for (String candidate : candidates) {
          if (candidate != null && !candidate.isEmpty() && !replaced.contains(candidate)) {
            replaced.add(candidate);
          }
        }
        for (String value : replaced) {
          destroySession(value);
        }
        recordedSession[0] = null;
      }
      String cookieValue = existing != null ? store.update(existing, data) : store.create(data);
      if (!cookieValue.equals(existing)) {
        SessionCookieTooLargeException tooLarge = sessionCookieTooLarge(cookieValue);
        if (tooLarge != null) {
          if (existing == null) {
            destroySession(cookieValue);
          }
          throw new CallbackFailure(
              new BffCallbackError(
                  "server_error", "the session is too large to store in a cookie", tooLarge));
        }
        setSessionCookie(jar, cookieValue);
      }
      if (existing == null && recordsSessionForPendingSignIns(cookieValue)) {
        recordedSession[0] = cookieValue;
      }
      return exchanged.returnTo();
    } catch (InterruptedException | CallbackFailure e) {
      throw e;
    } catch (Exception e) {
      throw exchangeFailed(e);
    }
  }

  private static CallbackFailure exchangeFailed(Exception cause) {
    return new CallbackFailure(
        new BffCallbackError("invalid_grant", "code exchange failed", cause));
  }

  // ---------------------------------------------------------------------------------------------
  // Logout

  /**
   * Signs the browser out: revokes the refresh token, ends the session, clears the cookie and
   * redirects to {@code return_to}, or to the authorization server's end-session endpoint with
   * {@link Builder#rpInitiatedLogout}. A {@code GET} must come from this origin and any other
   * method must carry the CSRF header.
   *
   * @param request the request
   * @return a {@code 302} for {@code GET} or a {@code 303}, or {@code 403} when the CSRF guard
   *     refuses it
   * @throws OAuth2Exception when the session store fails
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse handleLogout(HttpRequest request) throws InterruptedException {
    CookieJar jar = CookieJar.fromHeaders(request.headers());
    String cookieValue = nonEmpty(jar.get(cookieName));
    boolean get = request.method().equals("GET");
    if (cookieValue != null && csrf != null) {
      boolean ok = get ? sameOriginOk(request) : csrfHeaderOk(request);
      if (!ok) {
        return finish(jar, noStore(csrfReject()));
      }
    }
    Secret idToken = null;
    if (cookieValue != null) {
      SessionData data = readStore(cookieValue);
      if (data != null) {
        idToken = data.tokens().idToken();
        Secret refreshToken = data.refreshToken();
        if (refreshToken != null) {
          try {
            client.revoke(refreshToken, TokenTypeHint.REFRESH_TOKEN);
          } catch (InterruptedException e) {
            throw e;
          } catch (RuntimeException e) {
            // Revocation is best effort: the session ends either way.
          }
        }
      }
      try {
        destroySession(cookieValue);
      } catch (InterruptedException e) {
        throw e;
      } catch (Exception e) {
        throw OAuth2Exception.from(e);
      }
      deleteSessionCookie(jar);
    }
    String returnTo = safeReturnTo(firstValues(request.uri().getRawQuery()).get("return_to"));
    int status = get ? 302 : 303;
    if (rpInitiatedLogout) {
      String target = endSessionTarget(request, returnTo, idToken);
      if (target != null) {
        return finish(jar, noStore(redirect(target, status)));
      }
      warnLogoutIsLocalOnly();
    }
    return finish(jar, noStore(redirect(returnTo, status)));
  }

  private @Nullable String endSessionTarget(
      HttpRequest request, String returnTo, @Nullable Secret idToken) throws InterruptedException {
    String postLogout = appOrigin(request) + (returnTo.startsWith("/") ? returnTo : "/" + returnTo);
    try {
      String target = client.endSessionUrl(postLogout, idToken);
      return target == null || target.equals(postLogout) ? null : target;
    } catch (InterruptedException e) {
      throw e;
    } catch (RuntimeException e) {
      return null;
    }
  }

  private void warnLogoutIsLocalOnly() {
    if (!warnedLogoutIsLocalOnly.getAndSet(true)) {
      LOG.log(
          System.Logger.Level.WARNING,
          "rpInitiatedLogout is on but no end-session endpoint is known, so logout only clears"
              + " this app's session; the identity provider's stays alive and the next sign-in"
              + " will be silent. Give the client an issuer whose metadata names the endpoint, or"
              + " configure the end_session_endpoint explicitly.");
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Session probe

  /**
   * Answers the browser's session probe: {@code {"isAuthenticated", "user", "sessionExpiresIn",
   * "logoutUrl"}}. A request with a session cookie must carry the CSRF header.
   *
   * @param request the request
   * @return {@code 200} with the session's state, or {@code 403} when the CSRF guard refuses it
   * @throws OAuth2Exception when the session store fails
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse handleSession(HttpRequest request) throws InterruptedException {
    CookieJar jar = CookieJar.fromHeaders(request.headers());
    Map<String, @Nullable Object> signedOut = new LinkedHashMap<>();
    signedOut.put("isAuthenticated", false);
    signedOut.put("user", null);
    String cookieValue = nonEmpty(jar.get(cookieName));
    if (cookieValue == null) {
      return finish(jar, noStore(json(200, signedOut)));
    }
    if (csrf != null && !csrfHeaderOk(request)) {
      return finish(jar, noStore(csrfReject()));
    }
    SessionData data = readLiveSession(jar, cookieValue);
    Map<String, @Nullable Object> body = signedOut;
    if (data != null) {
      SessionState state = signedInState(data);
      body = new LinkedHashMap<>();
      body.put("isAuthenticated", true);
      body.put("user", state.user());
      Duration expiresIn = state.sessionExpiresIn();
      body.put("sessionExpiresIn", expiresIn == null ? null : expiresIn.toSeconds());
      body.put("logoutUrl", state.logoutUrl());
    }
    return finish(jar, noStore(json(200, body)));
  }

  /**
   * Reads the session a request carries, for a server-rendered page. Unlike {@link #handleSession}
   * it applies no CSRF guard: use it only to render, never to act.
   *
   * @param request the request
   * @return the session's state and the cookies the response must carry
   * @throws OAuth2Exception when the session store fails
   * @throws InterruptedException when the thread is interrupted
   */
  public SessionRead readSession(HttpRequest request) throws InterruptedException {
    CookieJar jar = CookieJar.fromHeaders(request.headers());
    String cookieValue = jar.get(cookieName);
    SessionData data = cookieValue == null ? null : readLiveSession(jar, cookieValue);
    return new SessionRead(
        data == null ? SessionState.SIGNED_OUT : signedInState(data), jar.setCookieHeaders());
  }

  private SessionState signedInState(SessionData data) {
    Instant expiresAt = data.tokens().expiresAt();
    Duration expiresIn = null;
    if (expiresAt != null) {
      long millis = Math.max(0, Duration.between(clock.instant(), expiresAt).toMillis());
      expiresIn = Duration.ofSeconds((millis + 500) / 1000);
    }
    return new SessionState(true, data.user(), expiresIn, paths.logout());
  }

  // ---------------------------------------------------------------------------------------------
  // Back-channel logout

  /**
   * Receives an OpenID Connect Back-Channel Logout request and ends the sessions its logout token
   * names.
   *
   * @param request the issuer's {@code POST}
   * @return {@code 200}, or {@code 400} for a missing, refused or oversized token
   * @throws OAuth2Exception when the session store fails
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse handleBackchannel(HttpRequest request) throws InterruptedException {
    BackchannelLogout options = backchannel;
    if (options == null || !(store instanceof BackchannelLogoutStore logoutStore)) {
      return noStore(json(400, Map.of("error", "not_supported")));
    }
    Optional<String> declared = request.headers().first("content-length");
    boolean declaredOver = false;
    if (declared.isPresent()) {
      String trimmed = declared.get().trim();
      if (!trimmed.isEmpty() && trimmed.chars().allMatch(c -> c >= '0' && c <= '9')) {
        declaredOver = trimmed.length() > 10 || Long.parseLong(trimmed) > options.maxBodyBytes();
      }
    }
    if (request.bodyLength() > options.maxBodyBytes() || declaredOver) {
      return badBackchannel("request body is too large");
    }
    String essence = request.headers().first("content-type").orElse("");
    int semicolon = essence.indexOf(';');
    essence = (semicolon < 0 ? essence : essence.substring(0, semicolon)).trim();
    String logoutToken = null;
    if (essence.equalsIgnoreCase("application/x-www-form-urlencoded")) {
      for (Map.Entry<String, String> pair :
          ProxyUrl.formParse(new String(request.body(), StandardCharsets.UTF_8))) {
        if (pair.getKey().equals("logout_token")) {
          logoutToken = pair.getValue();
          break;
        }
      }
    }
    if (logoutToken == null || logoutToken.isEmpty()) {
      return badBackchannel("missing logout_token");
    }
    LogoutCriteria subject;
    try {
      subject = options.verifier().verifyLogoutToken(logoutToken);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      subject = null;
    }
    if (subject == null || (subject.sub() == null && subject.sid() == null)) {
      return badBackchannel("invalid logout_token");
    }
    DpopReplayStore replayStore = options.replayStore();
    if (replayStore != null) {
      String refused = spendLogoutToken(replayStore, logoutToken);
      if (refused != null) {
        return badBackchannel(refused);
      }
    }
    try {
      logoutStore.destroyByLogout(subject);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      throw OAuth2Exception.from(e);
    }
    return HttpResponse.of(200, HttpHeaders.of("cache-control", "no-store"), new byte[0]);
  }

  /** Spends the token's {@code jti}; why it is refused, or {@code null} when it was fresh. */
  private static @Nullable String spendLogoutToken(DpopReplayStore replayStore, String token)
      throws InterruptedException {
    String[] parts = token.split("\\.", -1);
    @Nullable Map<String, @Nullable Object> claims;
    try {
      claims = parts.length == 3 ? Json.parseObject(Crypto.base64urlDecode(parts[1])) : null;
    } catch (RuntimeException e) {
      claims = null;
    }
    if (claims != null
        && claims.get("jti") instanceof String jti
        && !jti.isEmpty()
        && claims.get("exp") instanceof Number exp) {
      double seconds = exp.doubleValue();
      if (Double.isFinite(seconds)
          && seconds > Instant.MIN.getEpochSecond()
          && seconds < Instant.MAX.getEpochSecond()) {
        long whole = (long) Math.floor(seconds);
        Instant expiresAt = Instant.ofEpochSecond(whole, (long) ((seconds - whole) * 1e9));
        try {
          return replayStore.spend("logout-token:" + jti, expiresAt)
              ? null
              : "logout_token already used";
        } catch (InterruptedException e) {
          throw e;
        } catch (Exception e) {
          throw OAuth2Exception.from(e);
        }
      }
    }
    return "invalid logout_token";
  }

  private static HttpResponse badBackchannel(String description) {
    Map<String, @Nullable Object> body = new LinkedHashMap<>();
    body.put("error", "invalid_request");
    body.put("error_description", description);
    return noStore(json(400, body));
  }

  // ---------------------------------------------------------------------------------------------
  // Token attachment and refresh

  /**
   * Prepares an API request: attaches the session's access token as {@code Authorization: Bearer},
   * refreshing it first when it is within the refresh skew of expiring. A request that already
   * carries a bearer token passes through untouched; one with a session cookie must carry the CSRF
   * header.
   *
   * @param request the browser's request
   * @return the request to forward with the cookies to set, or the response to answer with
   * @throws OAuth2Exception when the session store fails
   * @throws InterruptedException when the thread is interrupted
   */
  public AttachToken attachToken(HttpRequest request) throws InterruptedException {
    if (hasBearer(request)) {
      return new AttachToken.Continue(request, List.of());
    }
    CookieJar jar = CookieJar.fromHeaders(request.headers());
    if (csrfRefuses(jar, request)) {
      return new AttachToken.Respond(finish(jar, csrfReject()));
    }
    Refreshed resolved;
    try {
      resolved = resolveSessionEntry(jar, originOverride(request));
    } catch (SessionCookieTooLargeException e) {
      return new AttachToken.Respond(
          finish(jar, errorJson(500, "server_error", "the session is too large for its cookie")));
    }
    if (resolved.kind() == Kind.UNAVAILABLE) {
      return new AttachToken.Respond(
          finish(
              jar,
              errorJson(502, "temporarily_unavailable", "token refresh temporarily unavailable")));
    }
    SessionEntry entry = resolved.entry();
    if (entry == null) {
      return new AttachToken.Continue(request, jar.setCookieHeaders());
    }
    HttpRequest authorized =
        request.toBuilder()
            .headers(
                request.headers().toBuilder()
                    .set("authorization", "Bearer " + entry.data().tokens().accessToken().expose())
                    .build())
            .build();
    return new AttachToken.Continue(authorized, jar.setCookieHeaders());
  }

  record SessionEntry(String cookieValue, SessionData data) {}

  /** How a session resolved: active with its entry, gone, or unavailable for now. */
  enum Kind {
    ACTIVE,
    REVOKED,
    UNAVAILABLE
  }

  /** What resolving or refreshing a session ended with. */
  record Refreshed(Kind kind, @Nullable SessionEntry entry) {
    static Refreshed active(SessionEntry entry) {
      return new Refreshed(Kind.ACTIVE, entry);
    }
  }

  private static final Refreshed REVOKED = new Refreshed(Kind.REVOKED, null);
  private static final Refreshed UNAVAILABLE_REFRESH = new Refreshed(Kind.UNAVAILABLE, null);

  /** The live session, refreshed when due: active, gone ({@link #REVOKED}) or unavailable. */
  Refreshed resolveSessionEntry(CookieJar jar, @Nullable String origin)
      throws InterruptedException {
    String cookieValue = jar.get(cookieName);
    if (cookieValue == null) {
      return REVOKED;
    }
    SessionData data = readLiveSession(jar, cookieValue);
    if (data == null) {
      return REVOKED;
    }
    Instant expiresAt = data.tokens().expiresAt();
    boolean needsRefresh =
        expiresAt != null && expiresAt.minus(refreshSkew).isBefore(clock.instant());
    if (!needsRefresh || data.refreshToken() == null) {
      return Refreshed.active(new SessionEntry(cookieValue, data));
    }
    return refreshSessionEntry(jar, new SessionEntry(cookieValue, data), origin);
  }

  /**
   * Refreshes a session, sharing an in-flight refresh, and updates the browser's cookie: the
   * successor's value, or its deletion when the session ended.
   */
  Refreshed refreshSessionEntry(CookieJar jar, SessionEntry entry, @Nullable String origin)
      throws InterruptedException {
    String cookieValue = entry.cookieValue();
    Refreshed outcome = sharedRefresh(entry, origin);
    if (outcome.kind() == Kind.REVOKED) {
      deleteSessionCookie(jar);
      return outcome;
    }
    SessionEntry refreshed = outcome.entry();
    if (refreshed != null && !refreshed.cookieValue().equals(cookieValue)) {
      SessionCookieTooLargeException tooLarge = sessionCookieTooLarge(refreshed.cookieValue());
      if (tooLarge != null) {
        deleteSessionCookie(jar);
        throw tooLarge;
      }
      setSessionCookie(jar, refreshed.cookieValue());
      followRecordedSession(jar, cookieValue, refreshed.cookieValue());
    }
    return outcome;
  }

  private Refreshed sharedRefresh(SessionEntry entry, @Nullable String origin)
      throws InterruptedException {
    String key = entry.cookieValue();
    CompletableFuture<Refreshed> mine = new CompletableFuture<>();
    CompletableFuture<Refreshed> inFlight = refreshes.putIfAbsent(key, mine);
    if (inFlight != null) {
      try {
        return inFlight.get();
      } catch (ExecutionException e) {
        return UNAVAILABLE_REFRESH;
      }
    }
    Refreshed outcome = UNAVAILABLE_REFRESH;
    try {
      outcome = refreshUnlessReplaced(entry, origin);
      return outcome;
    } finally {
      refreshes.remove(key, mine);
      mine.complete(outcome);
    }
  }

  private Refreshed refreshUnlessReplaced(SessionEntry entry, @Nullable String origin)
      throws InterruptedException {
    RotatedCookies memo = rotated;
    if (memo == null) {
      return lockedRefresh(entry, origin);
    }
    String latest = entry.cookieValue();
    for (int i = 0; i < MAX_ROTATED_COOKIE_HOPS; i++) {
      String next = memo.successor(latest);
      if (next == null) {
        break;
      }
      latest = next;
    }
    if (!latest.equals(entry.cookieValue())) {
      try {
        SessionData data = store.read(latest);
        return data == null ? REVOKED : Refreshed.active(new SessionEntry(latest, data));
      } catch (InterruptedException e) {
        throw e;
      } catch (Exception e) {
        return UNAVAILABLE_REFRESH;
      }
    }
    RotatedCookies.Pending pending = memo.start(entry.cookieValue());
    String successor = null;
    try {
      Refreshed outcome = lockedRefresh(entry, origin);
      SessionEntry refreshed = outcome.entry();
      if (refreshed != null && !refreshed.cookieValue().equals(entry.cookieValue())) {
        successor = refreshed.cookieValue();
      }
      return outcome;
    } finally {
      memo.finish(pending, successor);
    }
  }

  private Refreshed lockedRefresh(SessionEntry entry, @Nullable String origin)
      throws InterruptedException {
    if (!(store instanceof RefreshLockStore lock)) {
      if (!warnedNoRefreshLock.getAndSet(true)) {
        LOG.log(
            System.Logger.Level.WARNING,
            "the BFF's session store has no refresh lock, so instances sharing it can refresh one"
                + " session at once and spend its refresh token twice; implement RefreshLockStore"
                + " on a shared store");
      }
      return exchangeRefresh(entry, null, origin);
    }
    SessionData seen = entry.data();
    String cookieValue = entry.cookieValue();
    try {
      return lock.withRefreshLock(
          cookieValue,
          lease -> {
            SessionData current;
            try {
              current = store.read(cookieValue);
            } catch (InterruptedException e) {
              throw e;
            } catch (Exception e) {
              return UNAVAILABLE_REFRESH;
            }
            if (current == null) {
              return REVOKED;
            }
            if (refreshedSince(seen, current)) {
              return Refreshed.active(new SessionEntry(cookieValue, current));
            }
            return exchangeRefresh(new SessionEntry(cookieValue, current), lease, origin);
          });
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return UNAVAILABLE_REFRESH;
    }
  }

  private static boolean refreshedSince(SessionData seen, SessionData current) {
    return !Secret.same(current.refreshToken(), seen.refreshToken())
        || !Secret.same(current.tokens().accessToken(), seen.tokens().accessToken());
  }

  private Refreshed exchangeRefresh(
      SessionEntry entry, @Nullable RefreshLease lease, @Nullable String origin)
      throws InterruptedException {
    String cookieValue = entry.cookieValue();
    SessionData data = entry.data();
    Secret refreshToken = data.refreshToken();
    if (refreshToken == null) {
      return UNAVAILABLE_REFRESH;
    }
    try {
      Secret heldIdToken = data.tokens().idToken();
      ClientToken result =
          client.refresh(refreshToken, null, new VerifyIssuerOptions(origin), heldIdToken);
      if (result.idToken() == null) {
        result =
            new ClientToken(
                result.accessToken(),
                result.tokenType(),
                result.refreshToken(),
                heldIdToken,
                result.scope(),
                result.expiresAt());
      } else {
        checkRefreshedIdToken(result, data, origin);
      }
      Map<String, @Nullable Object> held =
          heldIdToken != null && (data.sub() == null || data.iss() == null)
              ? payload(heldIdToken)
              : null;
      SessionData refreshed =
          new SessionData(
              result,
              data.user(),
              data.sid(),
              data.sub() != null ? data.sub() : textClaim(held, "sub"),
              data.iss() != null ? data.iss() : textClaim(held, "iss"),
              data.createdAt(),
              clock.instant());
      String next = lease != null ? lease.update(refreshed) : store.update(cookieValue, refreshed);
      return Refreshed.active(new SessionEntry(next, refreshed));
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      if (!revokes(e)) {
        return UNAVAILABLE_REFRESH;
      }
    }
    SessionData current;
    try {
      current = store.read(cookieValue);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return UNAVAILABLE_REFRESH;
    }
    if (current != null && !Secret.same(current.refreshToken(), refreshToken)) {
      return Refreshed.active(new SessionEntry(cookieValue, current));
    }
    if (lease == null) {
      try {
        destroySession(cookieValue);
        return REVOKED;
      } catch (InterruptedException e) {
        throw e;
      } catch (Exception e) {
        return UNAVAILABLE_REFRESH;
      }
    }
    if (current != null) {
      boolean destroyed;
      try {
        destroyed = lease.destroy(refreshToken);
      } catch (InterruptedException e) {
        throw e;
      } catch (Exception e) {
        return UNAVAILABLE_REFRESH;
      }
      if (!destroyed) {
        return afterRefusedDestroy(cookieValue, refreshToken);
      }
    }
    RotatedCookies memo = rotated;
    if (memo != null) {
      memo.forget(cookieValue);
    }
    return REVOKED;
  }

  /** An {@code invalid_grant} or {@code invalid_token} answer means the session is over. */
  private static boolean revokes(Exception e) {
    ErrorCode code =
        e instanceof UpstreamOAuth2Exception upstream
            ? upstream.code()
            : e instanceof OAuth2Exception local ? local.code() : null;
    return code == ErrorCode.Standard.INVALID_GRANT || code == ErrorCode.Standard.INVALID_TOKEN;
  }

  /**
   * Verifies a refreshed ID token and checks it repeats the session's {@code iss} and {@code sub}
   * (OpenID Connect Core 1.0 section 12.2): the held ID token's, or what the session kept of them
   * when it does not hold one.
   */
  private void checkRefreshedIdToken(
      ClientToken refreshed, SessionData data, @Nullable String origin)
      throws InterruptedException {
    Map<String, @Nullable Object> claims =
        client.verifyIdToken(
            refreshed, null, IdTokenAudiencePolicy.SOLE_AUDIENCE, new VerifyIssuerOptions(origin));
    Secret held = data.tokens().idToken();
    if (held == null) {
      Map<String, @Nullable Object> user = data.user();
      Object sub = data.sub() != null ? data.sub() : user == null ? null : user.get("sub");
      if (sub != null
          && (!Objects.equals(claims.get("sub"), sub)
              || (data.iss() != null && !Objects.equals(claims.get("iss"), data.iss())))) {
        throw new InvalidIdTokenException(InvalidIdTokenException.Reason.INVALID);
      }
      return;
    }
    Map<String, @Nullable Object> original = payload(held);
    if (original == null
        || !Objects.equals(claims.get("iss"), original.get("iss"))
        || !Objects.equals(claims.get("sub"), original.get("sub"))) {
      throw new InvalidIdTokenException(InvalidIdTokenException.Reason.INVALID);
    }
  }

  private static @Nullable String textClaim(
      @Nullable Map<String, @Nullable Object> claims, String name) {
    return claims != null && claims.get(name) instanceof String value ? value : null;
  }

  /** The claims of an ID token this BFF verified when it stored it. */
  private static @Nullable Map<String, @Nullable Object> payload(Secret idToken) {
    String[] parts = idToken.expose().split("\\.", -1);
    if (parts.length != 3) {
      return null;
    }
    try {
      return Json.parseObject(Base64Url.decodeStrict(parts[1]));
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  private Refreshed afterRefusedDestroy(String cookieValue, Secret refreshToken)
      throws InterruptedException {
    try {
      SessionData current = store.read(cookieValue);
      if (current == null) {
        return REVOKED;
      }
      if (!Secret.same(current.refreshToken(), refreshToken)) {
        return Refreshed.active(new SessionEntry(cookieValue, current));
      }
      return UNAVAILABLE_REFRESH;
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return UNAVAILABLE_REFRESH;
    }
  }

  /**
   * Authenticates a request to a route the BFF's own server answers, such as a server-rendered page
   * or an API the BFF hosts: the session's access token (refreshed when due) or the request's own
   * bearer token goes through {@code resource}. A request with a session cookie must carry the CSRF
   * header; one with neither a session nor a token is authenticated without a credential, so the
   * resource server answers its own {@code 401}.
   *
   * @param resource the resource server that verifies the token
   * @param request the request
   * @param requiredScope the scope this route needs, or {@code null} for the server's own
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the verified token with the cookies to set, or the response to answer with
   * @throws OAuth2Exception when the session store fails
   * @throws InterruptedException when the thread is interrupted
   */
  public <C extends Client, U extends User> Protected<C, U> protect(
      ResourceServer<C, U> resource, HttpRequest request, @Nullable Scope requiredScope)
      throws InterruptedException {
    CookieJar jar = CookieJar.fromHeaders(request.headers());
    HttpHeaders headers;
    if (hasBearer(request)) {
      headers = request.headers();
    } else {
      if (csrfRefuses(jar, request)) {
        return new Protected.Respond<>(finish(jar, csrfReject()));
      }
      Refreshed resolved;
      try {
        resolved = resolveSessionEntry(jar, originOverride(request));
      } catch (SessionCookieTooLargeException e) {
        return new Protected.Respond<>(
            finish(jar, errorJson(500, "server_error", "the session is too large for its cookie")));
      }
      if (resolved.kind() == Kind.UNAVAILABLE) {
        return new Protected.Respond<>(
            finish(
                jar,
                errorJson(
                    502, "temporarily_unavailable", "token refresh temporarily unavailable")));
      }
      SessionEntry entry = resolved.entry();
      if (entry != null) {
        headers =
            request.headers().toBuilder()
                .set("authorization", "Bearer " + entry.data().tokens().accessToken().expose())
                .build();
      } else {
        HttpHeaders.Builder host = HttpHeaders.builder();
        request.headers().first("host").ifPresent(value -> host.set("host", value));
        headers = host.build();
      }
    }
    HttpRequest bodyless =
        HttpRequest.builder(request.method(), request.uri()).headers(headers).build();
    try {
      Token<C, U> token =
          requiredScope == null
              ? resource.authenticate(bodyless)
              : resource.authenticate(bodyless, requiredScope);
      return new Protected.Authenticated<>(token, jar.setCookieHeaders());
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return new Protected.Respond<>(finish(jar, errorResponse(OAuth2Exception.from(e))));
    }
  }

  private static HttpResponse errorResponse(OAuth2Exception error) {
    HttpHeaders.Builder headers = HttpHeaders.builder();
    error
        .headers()
        .map()
        .forEach((name, values) -> {
          if (!name.equalsIgnoreCase("content-type")) {
            values.forEach(value -> headers.add(name, value));
          }
        });
    headers.set("content-type", OAuth2Exception.OAUTH2_MEDIA_TYPE);
    return HttpResponse.of(error.status(), headers.build(), error.toOAuth2JsonBytes());
  }

  private static boolean hasBearer(HttpRequest request) {
    String value = request.headers().first("authorization").orElse(null);
    if (value == null) {
      return false;
    }
    int space = -1;
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f') {
        space = i;
        break;
      }
    }
    return space > 0
        && value.substring(0, space).equalsIgnoreCase("bearer")
        && !value.substring(space + 1).strip().isEmpty();
  }

  // ---------------------------------------------------------------------------------------------
  // Sessions

  private String safeReturnTo(@Nullable String value) {
    return ReturnTo.safe(value, defaultReturnTo, maxReturnToLength);
  }

  private @Nullable Secret sessionToReplace(CookieJar jar) throws InterruptedException {
    if (sessionMode != SessionMode.OWN || statelessStore) {
      return null;
    }
    String inbound = jar.get(cookieName);
    if (inbound == null || inbound.length() > MAX_RECORDED_SESSION_ID_LENGTH) {
      return null;
    }
    try {
      return store.read(inbound) == null ? null : Secret.of(inbound);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return Secret.of(inbound);
    }
  }

  private void destroySession(String cookieValue) throws Exception {
    RotatedCookies memo = rotated;
    if (memo != null) {
      memo.forget(cookieValue);
    }
    store.destroy(cookieValue);
  }

  private @Nullable SessionData readStore(String cookieValue) throws InterruptedException {
    try {
      return store.read(cookieValue);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      throw OAuth2Exception.from(e);
    }
  }

  private boolean isBeyondSessionMaxAge(SessionData data) {
    if (sessionMode != SessionMode.OWN || !data.createdAt().isAfter(Instant.EPOCH)) {
      return false;
    }
    return Duration.between(data.createdAt(), clock.instant()).compareTo(sessionMaxAge) > 0;
  }

  private @Nullable SessionData readLiveSession(CookieJar jar, String cookieValue)
      throws InterruptedException {
    SessionData data = readStore(cookieValue);
    if (data == null) {
      return null;
    }
    if (!isBeyondSessionMaxAge(data)) {
      return data;
    }
    try {
      destroySession(cookieValue);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      throw OAuth2Exception.from(e);
    }
    deleteSessionCookie(jar);
    return null;
  }

  private void setSessionCookie(CookieJar jar, String cookieValue) {
    jar.set(cookieName, cookieValue, cookie, cookieMaxAge);
  }

  private void deleteSessionCookie(CookieJar jar) {
    jar.delete(cookieName, cookie);
  }

  private @Nullable SessionCookieTooLargeException sessionCookieTooLarge(String cookieValue) {
    int size = cookieName.length() + 1 + CookieJar.encodeUriComponent(cookieValue).length();
    return size > MAX_SESSION_COOKIE_NAME_VALUE_BYTES
        ? new SessionCookieTooLargeException(size, MAX_SESSION_COOKIE_NAME_VALUE_BYTES)
        : null;
  }

  private boolean recordsSessionForPendingSignIns(String cookieValue) {
    return sessionMode == SessionMode.OWN
        && !statelessStore
        && cookie.sameSite() == SameSite.STRICT
        && cookieMaxAge != null
        && cookieValue.length() <= MAX_RECORDED_SESSION_ID_LENGTH;
  }

  // ---------------------------------------------------------------------------------------------
  // The pending sign-in state cookie

  /** The digests of the states this browser started, and the session it had when it started. */
  private record LoginState(List<String> hashes, @Nullable String session) {}

  private LoginState readLoginState(CookieJar jar) {
    String value = jar.get(loginStateCookieName);
    List<String> hashes = new ArrayList<>();
    String session = null;
    if (value == null) {
      return new LoginState(hashes, null);
    }
    for (String part : value.split("\\.", -1)) {
      if (part.startsWith(LOGIN_STATE_SESSION_PREFIX)) {
        String decoded = decodeRecordedSession(part.substring(LOGIN_STATE_SESSION_PREFIX.length()));
        if (decoded != null) {
          session = decoded;
        }
      } else if (!part.isEmpty()) {
        hashes.add(part);
      }
    }
    return new LoginState(hashes, session);
  }

  private static @Nullable String decodeRecordedSession(String encoded) {
    try {
      byte[] bytes = Base64Url.decodeStrict(encoded);
      String value =
          StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString();
      return !value.isEmpty() && value.length() <= MAX_RECORDED_SESSION_ID_LENGTH ? value : null;
    } catch (IllegalArgumentException | java.nio.charset.CharacterCodingException e) {
      return null;
    }
  }

  private void followRecordedSession(CookieJar jar, String previous, String successor) {
    LoginState state = readLoginState(jar);
    if (!previous.equals(state.session())) {
      return;
    }
    writeLoginState(
        jar,
        new LoginState(
            state.hashes(), recordsSessionForPendingSignIns(successor) ? successor : null));
  }

  private void writeLoginState(CookieJar jar, LoginState state) {
    if (state.hashes().isEmpty()) {
      jar.delete(loginStateCookieName, loginState);
      return;
    }
    int skip = Math.max(0, state.hashes().size() - MAX_PENDING_LOGIN_STATES);
    List<String> parts = new ArrayList<>(state.hashes().subList(skip, state.hashes().size()));
    String session = state.session();
    if (session != null) {
      parts.add(
          LOGIN_STATE_SESSION_PREFIX
              + java.util.Base64.getUrlEncoder()
                  .withoutPadding()
                  .encodeToString(session.getBytes(StandardCharsets.UTF_8)));
    }
    jar.set(
        loginStateCookieName, String.join(LOGIN_STATE_SEPARATOR, parts), loginState, loginStateTtl);
  }

  // ---------------------------------------------------------------------------------------------
  // CSRF and origins

  /**
   * Whether the CSRF guard refuses a credentialed request: it has a session cookie but no header.
   */
  boolean csrfRefuses(CookieJar jar, HttpRequest request) {
    return csrf != null && jar.get(cookieName) != null && !csrfHeaderOk(request);
  }

  boolean csrfHeaderOk(HttpRequest request) {
    CsrfOptions guard = csrf;
    if (guard == null) {
      return true;
    }
    String value = request.headers().first(guard.headerName()).orElse(null);
    String expected = guard.headerValue();
    return expected != null ? expected.equals(value) : value != null && !value.isEmpty();
  }

  private boolean sameOriginOk(HttpRequest request) {
    String site = nonEmpty(request.headers().first("sec-fetch-site").orElse(null));
    if (site != null) {
      return site.equals("same-origin") || site.equals("none");
    }
    List<@Nullable String> targets = new ArrayList<>();
    targets.add(requestOrigin(request));
    targets.add(appOrigin(request));
    for (String name : List.of("origin", "referer")) {
      String value = nonEmpty(request.headers().first(name).orElse(null));
      if (value != null) {
        String origin = origin(value);
        return origin != null && targets.contains(origin);
      }
    }
    return false;
  }

  /** The origin the request names, from an absolute request URI or else its {@code Host}. */
  private static @Nullable String requestOrigin(HttpRequest request) {
    URI uri = request.uri();
    if (uri.isAbsolute()) {
      return origin(uri.toString());
    }
    String host = request.headers().first("host").orElse("localhost");
    return origin("http://" + host + "/");
  }

  /**
   * The BFF's public origin for this request: the one {@link ResolveOrigin} names, else the
   * configured redirect URI's, else (when the redirect URI is derived) the request's.
   */
  private @Nullable String appOrigin(HttpRequest request) {
    String override = originOverride(request);
    if (override != null) {
      return override;
    }
    return redirectUri == null ? requestOrigin(request) : origin(redirectUri);
  }

  /**
   * The origin {@link ResolveOrigin} names for the request, normalized, or {@code null}.
   *
   * @throws OAuth2Exception {@code server_error} when the answer is not {@code
   *     scheme://host[:port]}
   */
  @Nullable String originOverride(HttpRequest request) {
    ResolveOrigin resolve = resolveOrigin;
    if (resolve == null) {
      return null;
    }
    String value = resolve.resolve(request);
    if (value == null) {
      return null;
    }
    String normalized = null;
    try {
      URI uri = new URI(value);
      String path = uri.getRawPath();
      if (uri.getRawUserInfo() == null
          && uri.getRawQuery() == null
          && uri.getRawFragment() == null
          && (path == null || path.isEmpty() || path.equals("/"))) {
        normalized = origin(value);
      }
    } catch (URISyntaxException e) {
      normalized = null;
    }
    if (normalized == null) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR, "resolveOrigin answered a value that is not an origin");
    }
    return normalized;
  }

  /**
   * The redirect URI for this request: the configured one, moved to {@code origin} when one is
   * named, or the derived {@code <origin><callback path>}.
   */
  private String redirectUriFor(HttpRequest request, @Nullable String origin) {
    String configured = redirectUri;
    if (configured != null) {
      if (origin == null) {
        return configured;
      }
      URI uri = URI.create(configured);
      String own = uri.getScheme() + "://" + uri.getRawAuthority();
      return origin + configured.substring(own.length());
    }
    String base = origin != null ? origin : requestOrigin(request);
    if (base == null) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR,
          "the request names no origin to derive the redirect URI");
    }
    return base + paths.callback();
  }

  /** The ASCII serialization of a URL's origin, or {@code null} when it has none. */
  static @Nullable String origin(String url) {
    URI uri;
    try {
      uri = new URI(url);
    } catch (URISyntaxException e) {
      return null;
    }
    String scheme = uri.getScheme();
    String host = uri.getHost();
    if (scheme == null || host == null) {
      return null;
    }
    scheme = scheme.toLowerCase(Locale.ROOT);
    int port = uri.getPort();
    int defaultPort =
        switch (scheme) {
          case "http", "ws" -> 80;
          case "https", "wss" -> 443;
          default -> -2;
        };
    if (defaultPort == -2) {
      return null;
    }
    return scheme
        + "://"
        + host.toLowerCase(Locale.ROOT)
        + (port < 0 || port == defaultPort ? "" : ":" + port);
  }

  // ---------------------------------------------------------------------------------------------
  // Responses

  private static @Nullable String nonEmpty(@Nullable String value) {
    return value == null || value.isEmpty() ? null : value;
  }

  private static Map<String, String> firstValues(@Nullable String rawQuery) {
    Map<String, String> values = new LinkedHashMap<>();
    for (Map.Entry<String, String> pair : ProxyUrl.formParse(rawQuery == null ? "" : rawQuery)) {
      values.putIfAbsent(pair.getKey(), pair.getValue());
    }
    return values;
  }

  static HttpResponse json(int status, Map<String, ? extends @Nullable Object> body) {
    return HttpResponse.of(
        status, HttpHeaders.of("content-type", "application/json"), Json.write(body));
  }

  static HttpResponse errorJson(int status, String error, String description) {
    Map<String, @Nullable Object> body = new LinkedHashMap<>();
    body.put("error", error);
    body.put("error_description", description);
    return json(status, body);
  }

  private static HttpResponse redirect(String location, int status) {
    return HttpResponse.of(status, HttpHeaders.of("location", location), new byte[0]);
  }

  private static HttpResponse noStore(HttpResponse response) {
    return HttpResponse.of(
        response.status(),
        response.headers().toBuilder()
            .set("cache-control", "no-store")
            .set("vary", "Cookie")
            .build(),
        response.body());
  }

  static HttpResponse finish(CookieJar jar, HttpResponse response) {
    List<String> cookies = jar.setCookieHeaders();
    if (cookies.isEmpty()) {
      return response;
    }
    HttpHeaders.Builder headers = response.headers().toBuilder();
    for (String value : cookies) {
      headers.add("set-cookie", value);
    }
    return HttpResponse.of(response.status(), headers.build(), response.body());
  }

  static HttpResponse csrfReject() {
    return errorJson(
        403, "csrf_validation_failed", "Missing or invalid CSRF header on a credentialed request.");
  }

  @Override
  public String toString() {
    return "Bff[cookieName="
        + cookieName
        + ", paths="
        + paths
        + ", sessionMode="
        + sessionMode
        + "]";
  }
}
