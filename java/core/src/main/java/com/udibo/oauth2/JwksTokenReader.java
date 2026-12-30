package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.SocketHttpTransport;
import com.udibo.oauth2.internal.Base64Url;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * Validates RFC 9068 JWT access tokens against the issuer's published keys.
 *
 * <p>A token is accepted when its compact form is canonical, its {@code typ} is an accepted access
 * token type ({@code at+jwt} by default, with or without {@code application/}), its {@code alg} is
 * allowed and matches the key, a key from the issuer's JWKS verifies it, and its claims hold: the
 * configured {@code iss}, an accepted {@code aud}, non-empty {@code sub}, client id and token id
 * claims, a numeric {@code iat}, an {@code exp} not passed and an {@code nbf} not ahead (both with
 * the reader's clock skew), and none of the ID token claims {@code nonce}, {@code at_hash}, {@code
 * c_hash} or {@code s_hash}. Anything else comes back {@code null}.
 *
 * <p>The key set is found from {@link Builder#jwksUri} or by discovery from the issuer, cached for
 * {@link Builder#cacheMaxAge}, and fetched at most once per {@link Builder#minFetchInterval}, also
 * when a token names an unknown {@code kid}. One caller refreshes a stale key set while the others
 * go on with the cached keys. A failed refresh keeps serving the cached keys until {@link
 * Builder#maxStale} has passed since the last successful fetch; with none cached, or once they are
 * dropped, {@link #getToken} throws {@code temporarily_unavailable}. Neither discovery nor the key
 * request follows a redirect.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public final class JwksTokenReader<TClient extends Client, TUser extends User>
    implements TokenReader<TClient, TUser> {
  /** Default leeway on {@code exp} and {@code nbf}, thirty seconds. */
  public static final Duration DEFAULT_CLOCK_SKEW = Duration.ofSeconds(30);

  /** Default time a fetched key set is served before a refresh, ten minutes. */
  public static final Duration DEFAULT_CACHE_MAX_AGE = Duration.ofMinutes(10);

  /**
   * Default time after the last successful fetch that cached keys keep serving while refreshes
   * fail, twenty-four hours.
   */
  public static final Duration DEFAULT_MAX_STALE = Duration.ofHours(24);

  /** Default shortest gap between key set fetches, thirty seconds. */
  public static final Duration DEFAULT_MIN_FETCH_INTERVAL = Duration.ofSeconds(30);

  /** Default deadline for one discovery or key set request, five seconds. */
  public static final Duration DEFAULT_FETCH_TIMEOUT = Duration.ofSeconds(5);

  /** The most keys a key set may hold. */
  static final int MAX_KEYS = 128;

  private static final int MAX_TOKEN_LENGTH = 65536;
  private static final List<String> ID_TOKEN_CLAIMS =
      List.of("nonce", "at_hash", "c_hash", "s_hash");

  private final String issuer;
  private final List<String> audiences;
  private final @Nullable String jwksUri;
  private final Set<String> algorithms;
  private final Set<String> types;
  private final String clientIdClaim;
  private final String tokenIdClaim;
  private final Duration clockSkew;
  private final Clock clock;
  private final Duration cacheMaxAge;
  private final Duration maxStale;
  private final Duration minFetchInterval;
  private final HttpLimits limits;
  private final HttpTransport transport;
  private final boolean allowLoopbackHttp;
  private final ClaimProjection<TClient> clients;
  private final boolean acceptUntyped;
  private final @Nullable ClaimProjection<TUser> users;

  private final ReentrantLock fetchLock = new ReentrantLock();
  private volatile @Nullable CachedKeys cached;
  private @Nullable Instant lastAttempt;

  private JwksTokenReader(
      Builder<TClient, TUser> b, ClaimProjection<TClient> clients, HttpTransport transport) {
    this.issuer = b.issuer;
    this.audiences = List.copyOf(b.audiences);
    this.jwksUri = b.jwksUri;
    this.algorithms = Set.copyOf(b.algorithms);
    LinkedHashSet<String> accepted = new LinkedHashSet<>();
    for (String typ : b.types) {
      String name = normalizeType(typ);
      accepted.add(name);
      accepted.add("application/" + name);
    }
    this.types = Set.copyOf(accepted);
    this.clientIdClaim = b.clientIdClaim;
    this.tokenIdClaim = b.tokenIdClaim;
    this.clockSkew = b.clockSkew;
    this.clock = b.clock;
    this.cacheMaxAge = b.cacheMaxAge;
    this.maxStale = b.maxStale;
    this.minFetchInterval = b.minFetchInterval;
    this.limits = new HttpLimits(b.fetchTimeout, b.maxResponseBytes);
    this.transport = transport;
    this.allowLoopbackHttp = b.allowLoopbackHttp;
    this.clients = clients;
    this.users = b.users;
    this.acceptUntyped = b.acceptUntyped;
  }

  /**
   * A builder for a reader of tokens from {@code issuer} for this resource server.
   *
   * @param issuer the expected {@code iss}, also the discovery base without {@link Builder#jwksUri}
   * @param audience an accepted {@code aud} value: this resource server's identifier
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the builder
   */
  public static <TClient extends Client, TUser extends User> Builder<TClient, TUser> builder(
      String issuer, String audience) {
    return new Builder<>(issuer, audience);
  }

  @Override
  public @Nullable Token<TClient, TUser> getToken(String accessToken) throws Exception {
    if (Secret.isPlaceholder(accessToken)) {
      return null;
    }
    Map<String, @Nullable Object> claims = verifyJwt(accessToken);
    return claims == null ? null : token(accessToken, claims);
  }

  /**
   * The verified claims of a compact JWS signed by one of the issuer's keys, before any claim check
   * but {@code exp} (with the configured skew), or {@code null} when it is refused. For {@link
   * DirectClient#verifyIdToken}.
   */
  @Nullable Map<String, @Nullable Object> verifyJwt(String compact) throws InterruptedException {
    Map<String, @Nullable Object> header = header(compact);
    if (header == null) {
      return null;
    }
    String alg = header.get("alg") instanceof String a ? a : "";
    String kid = header.get("kid") instanceof String k ? k : null;
    return verify(compact, alg, kid);
  }

  /**
   * The protected header when the envelope, {@code typ}, {@code alg} and {@code kid} are
   * acceptable.
   */
  private @Nullable Map<String, @Nullable Object> header(String compact) {
    if (compact.length() > MAX_TOKEN_LENGTH
        || compact.indexOf('\r') >= 0
        || compact.indexOf('\n') >= 0
        || compact.chars().filter(c -> c == '.').count() != 2) {
      return null;
    }
    Map<String, @Nullable Object> header;
    try {
      header = Json.parseObject(Base64Url.decodeStrict(compact.substring(0, compact.indexOf('.'))));
    } catch (IllegalArgumentException e) {
      return null;
    }
    if (header.containsKey("crit") || header.containsKey("b64")) {
      return null;
    }
    Object typ = header.get("typ");
    if (header.containsKey("typ") && !(typ instanceof String)) {
      return null;
    }
    String name = typ instanceof String t ? t.toLowerCase(Locale.ROOT) : "";
    if (name.isEmpty() ? !acceptUntyped : !types.contains(name)) {
      return null;
    }
    if (!(header.get("alg") instanceof String alg) || !algorithms.contains(alg)) {
      return null;
    }
    if (header.containsKey("kid") && !(header.get("kid") instanceof String k && !k.isEmpty())) {
      return null;
    }
    return header;
  }

  private @Nullable Map<String, @Nullable Object> verify(
      String compact, String alg, @Nullable String kid) throws InterruptedException {
    List<Map<String, @Nullable Object>> set = keys(false);
    Instant now = clock.instant();
    Lookup found = verifyWith(set, compact, alg, kid, now);
    if (found.claims != null || found.matched || kid == null) {
      return found.claims;
    }
    List<Map<String, @Nullable Object>> refreshed = keys(true);
    return refreshed.equals(set) ? null : verifyWith(refreshed, compact, alg, kid, now).claims;
  }

  private record Lookup(@Nullable Map<String, @Nullable Object> claims, boolean matched) {}

  private Lookup verifyWith(
      List<Map<String, @Nullable Object>> set,
      String compact,
      String alg,
      @Nullable String kid,
      Instant now) {
    boolean matched = false;
    for (Map<String, @Nullable Object> jwk : set) {
      if (kid != null && !kid.equals(jwk.get("kid"))) {
        continue;
      }
      matched = true;
      if (!usableFor(jwk, alg)) {
        continue;
      }
      Jwk.JwsKey key;
      try {
        key = Jwk.importPublic(jwk);
      } catch (IllegalArgumentException e) {
        continue;
      }
      if (!key.alg().equals(alg)) {
        continue;
      }
      Optional<Jws.Verified> verified = Jws.verify(compact, key, now, clockSkew);
      if (verified.isPresent()) {
        return new Lookup(verified.get().payload(), true);
      }
    }
    return new Lookup(null, matched);
  }

  private static boolean usableFor(Map<String, @Nullable Object> jwk, String alg) {
    if (jwk.containsKey("d") || jwk.containsKey("priv")) {
      return false;
    }
    if (jwk.containsKey("alg") && !alg.equals(jwk.get("alg"))) {
      return false;
    }
    if (jwk.containsKey("use") && !"sig".equals(jwk.get("use"))) {
      return false;
    }
    if (jwk.containsKey("key_ops")) {
      return jwk.get("key_ops") instanceof List<?> ops && ops.contains("verify");
    }
    return true;
  }

  private @Nullable Token<TClient, TUser> token(
      String compact, Map<String, @Nullable Object> claims) throws Exception {
    if (!issuer.equals(claims.get("iss")) || !Claims.hasAudience(claims.get("aud"), audiences)) {
      return null;
    }
    if (Claims.string(claims, clientIdClaim) == null
        || Claims.string(claims, tokenIdClaim) == null
        || Claims.string(claims, "sub") == null) {
      return null;
    }
    for (String name : ID_TOKEN_CLAIMS) {
      if (claims.containsKey(name)) {
        return null;
      }
    }
    Instant now = clock.instant();
    Object expClaim = claims.get("exp");
    Instant exp = Claims.numericDate(expClaim);
    if (Claims.numericDate(claims.get("iat")) == null
        || expClaim == null
        || exp == null
        || Expiry.isJwtExpired(Presence.of(expClaim), true, now, clockSkew)) {
      return null;
    }
    if (claims.containsKey("nbf")) {
      Instant nbf = Claims.numericDate(claims.get("nbf"));
      Instant second = Instant.ofEpochSecond(now.getEpochSecond());
      if (nbf == null || second.isBefore(nbf.minus(clockSkew))) {
        return null;
      }
    }
    // A fractional exp stays valid through the whole second that contains it.
    if (exp.getNano() != 0) {
      exp = Instant.ofEpochSecond(exp.getEpochSecond() + 1);
    }
    return Claims.token(Secret.of(compact), exp, claims, clientIdClaim, clients, users, false);
  }

  private record CachedKeys(List<Map<String, @Nullable Object>> keys, Instant fetchedAt) {}

  /**
   * The cached key set, refreshed when stale or (for an unknown {@code kid}) forced, at most once
   * per minimum fetch interval. Returns the same list object when nothing new was fetched, or when
   * another caller is already refreshing keys that can still be served.
   */
  private List<Map<String, @Nullable Object>> keys(boolean force) throws InterruptedException {
    CachedKeys held = servable();
    if (held != null && !force) {
      if (!stale(held) || !fetchLock.tryLock(0, TimeUnit.NANOSECONDS)) {
        return held.keys();
      }
    } else {
      fetchLock.lockInterruptibly();
    }
    try {
      held = servable();
      cached = held;
      if (held != null && !force && !stale(held)) {
        return held.keys();
      }
      Instant now = clock.instant();
      Instant attempted = lastAttempt;
      if (attempted != null && now.isBefore(attempted.plus(minFetchInterval))) {
        return requireKeys(held, null);
      }
      lastAttempt = now;
      try {
        List<Map<String, @Nullable Object>> fetched = fetch();
        cached = new CachedKeys(fetched, now);
        return fetched;
      } catch (InterruptedException e) {
        throw e;
      } catch (RuntimeException e) {
        held = servable();
        cached = held;
        return requireKeys(held, e);
      }
    } finally {
      fetchLock.unlock();
    }
  }

  private boolean stale(CachedKeys held) {
    return !clock.instant().isBefore(held.fetchedAt().plus(cacheMaxAge));
  }

  private @Nullable CachedKeys servable() {
    CachedKeys held = cached;
    return held == null
            || Duration.between(held.fetchedAt(), clock.instant()).compareTo(maxStale) > 0
        ? null
        : held;
  }

  private static List<Map<String, @Nullable Object>> requireKeys(
      @Nullable CachedKeys held, @Nullable Exception cause) {
    if (held != null) {
      return held.keys();
    }
    throw OAuth2Exception.builder(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE)
        .description("the issuer's signing keys are unavailable")
        .cause(cause)
        .build();
  }

  private List<Map<String, @Nullable Object>> fetch() throws InterruptedException {
    String target = jwksUri != null ? jwksUri : discoverJwksUri();
    Map<String, @Nullable Object> document = getJson(target);
    if (document == null
        || !(document.get("keys") instanceof List<?> list)
        || list.isEmpty()
        || list.size() > MAX_KEYS) {
      throw new IllegalStateException("the issuer's key set is not valid");
    }
    List<Map<String, @Nullable Object>> out = new ArrayList<>();
    for (Object entry : list) {
      if (entry instanceof Map<?, ?> map) {
        @SuppressWarnings("unchecked")
        Map<String, @Nullable Object> jwk = (Map<String, @Nullable Object>) map;
        out.add(jwk);
      }
    }
    return List.copyOf(out);
  }

  private String discoverJwksUri() throws InterruptedException {
    URI uri = URI.create(issuer);
    String origin = uri.getScheme() + "://" + uri.getRawAuthority();
    String path = uri.getRawPath() == null ? "" : stripTrailingSlash(uri.getRawPath());
    LinkedHashSet<String> candidates = new LinkedHashSet<>();
    candidates.add(origin + "/.well-known/oauth-authorization-server" + path);
    candidates.add(origin + "/.well-known/openid-configuration" + path);
    candidates.add(origin + path + "/.well-known/openid-configuration");
    for (String candidate : candidates) {
      Map<String, @Nullable Object> metadata = getJson(candidate);
      if (metadata == null || !issuer.equals(metadata.get("issuer"))) {
        continue;
      }
      if (metadata.get("jwks_uri") instanceof String found) {
        try {
          DirectClient.checkEndpoint(found, allowLoopbackHttp);
          return found;
        } catch (IllegalArgumentException e) {
          // An unsafe jwks_uri disqualifies this document; try the next.
        }
      }
    }
    throw new IllegalStateException("no usable issuer key set endpoint");
  }

  private @Nullable Map<String, @Nullable Object> getJson(String url) throws InterruptedException {
    HttpResponse response;
    try {
      response =
          transport.send(
              HttpRequest.builder("GET", URI.create(url))
                  .header("Accept", "application/json")
                  .build(),
              limits);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return null;
    }
    if (response.status() != 200) {
      return null;
    }
    try {
      return Json.parseObject(response.body());
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  private static String stripTrailingSlash(String path) {
    int end = path.length();
    while (end > 0 && path.charAt(end - 1) == '/') {
      end--;
    }
    return path.substring(0, end);
  }

  static String normalizeType(String typ) {
    String name = typ.trim().toLowerCase(Locale.ROOT);
    if (name.startsWith("application/")) {
      name = name.substring("application/".length());
    }
    if (name.isEmpty()) {
      throw new IllegalArgumentException("an access token type cannot be empty");
    }
    return name;
  }

  @Override
  public String toString() {
    return "JwksTokenReader[" + issuer + "]";
  }

  /**
   * Builds a {@link JwksTokenReader}.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public static final class Builder<TClient extends Client, TUser extends User> {
    private final String issuer;
    private final List<String> audiences = new ArrayList<>();
    private @Nullable String jwksUri;
    private Set<String> algorithms = Jws.ALGORITHMS;
    private List<String> types = List.of("at+jwt");
    private String clientIdClaim = "client_id";
    private String tokenIdClaim = "jti";
    private Duration clockSkew = DEFAULT_CLOCK_SKEW;
    private Clock clock = Clock.systemUTC();
    private Duration cacheMaxAge = DEFAULT_CACHE_MAX_AGE;
    private Duration maxStale = DEFAULT_MAX_STALE;
    private Duration minFetchInterval = DEFAULT_MIN_FETCH_INTERVAL;
    private Duration fetchTimeout = DEFAULT_FETCH_TIMEOUT;
    private int maxResponseBytes = HttpLimits.DEFAULT_MAX_KEY_SET_BYTES;
    private @Nullable HttpTransport transport;
    private boolean allowLoopbackHttp;
    private boolean allowPrivateNetwork;
    private @Nullable ClaimProjection<TClient> clients;
    private @Nullable ClaimProjection<TUser> users;
    private boolean acceptUntyped;

    private Builder(String issuer, String audience) {
      this.issuer = issuer;
      audience(audience);
    }

    /**
     * Accepts another {@code aud} value. A token passes when its {@code aud} holds any of them.
     *
     * @param audience the value
     * @return this builder
     */
    public Builder<TClient, TUser> audience(String audience) {
      if (audience.isEmpty()) {
        throw new IllegalArgumentException("an audience cannot be empty");
      }
      audiences.add(audience);
      return this;
    }

    /**
     * The key set's URL; without it the reader discovers {@code jwks_uri} from the issuer's
     * metadata (RFC 8414, then OpenID Connect Discovery), using a document only when its {@code
     * issuer} equals the configured issuer.
     *
     * @param uri the URL
     * @return this builder
     */
    public Builder<TClient, TUser> jwksUri(String uri) {
      this.jwksUri = uri;
      return this;
    }

    /**
     * The accepted header algorithms, a subset of ES256, RS256 and ML-DSA-44/65/87 (the default:
     * all of them). Pin it to what the issuer signs with.
     *
     * @param algorithms the algorithms
     * @return this builder
     */
    public Builder<TClient, TUser> algorithms(Set<String> algorithms) {
      this.algorithms = Set.copyOf(algorithms);
      return this;
    }

    /**
     * The accepted {@code typ} values, compared case-insensitively with an optional {@code
     * application/} prefix; {@code at+jwt} by default (RFC 9068 section 4). Widening it lets other
     * JWTs the issuer signs through; if you must, give this API an audience that is not a client
     * id.
     *
     * @param types the types
     * @return this builder
     */
    public Builder<TClient, TUser> types(List<String> types) {
      this.types = List.copyOf(types);
      return this;
    }

    /**
     * The claim that carries the client id, required on every token; {@code client_id} by default.
     *
     * @param claim the claim name
     * @return this builder
     */
    public Builder<TClient, TUser> clientIdClaim(String claim) {
      this.clientIdClaim = claim;
      return this;
    }

    /**
     * The claim that carries the token id, required on every token; {@code jti} by default.
     *
     * @param claim the claim name
     * @return this builder
     */
    public Builder<TClient, TUser> tokenIdClaim(String claim) {
      this.tokenIdClaim = claim;
      return this;
    }

    /**
     * The leeway on {@code exp} and {@code nbf}; {@link #DEFAULT_CLOCK_SKEW} by default.
     *
     * @param skew the leeway, whole seconds, not negative
     * @return this builder
     */
    public Builder<TClient, TUser> clockSkew(Duration skew) {
      this.clockSkew = skew;
      return this;
    }

    /**
     * The clock for claim checks and the key cache.
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder<TClient, TUser> clock(Clock clock) {
      this.clock = clock;
      return this;
    }

    /**
     * How long a fetched key set is served; {@link #DEFAULT_CACHE_MAX_AGE} by default.
     *
     * @param maxAge the age, not negative
     * @return this builder
     */
    public Builder<TClient, TUser> cacheMaxAge(Duration maxAge) {
      this.cacheMaxAge = maxAge;
      return this;
    }

    /**
     * How long after the last successful fetch the cached keys keep serving while refreshes fail;
     * {@link #DEFAULT_MAX_STALE} by default. Past it the cached keys are dropped and {@link
     * JwksTokenReader#getToken} throws {@code temporarily_unavailable} until a fetch succeeds, so a
     * key the issuer has withdrawn stops verifying even when the key set is unreachable. A very
     * large duration keeps serving them for as long as refreshes fail.
     *
     * @param maxStale the age, not negative and at least the minimum fetch interval
     * @return this builder
     */
    public Builder<TClient, TUser> maxStale(Duration maxStale) {
      this.maxStale = maxStale;
      return this;
    }

    /**
     * The shortest gap between fetches, which stops tokens with made-up {@code kid}s from turning
     * the reader against the key endpoint; {@link #DEFAULT_MIN_FETCH_INTERVAL} by default. Zero is
     * for tests only.
     *
     * @param interval the interval, not negative
     * @return this builder
     */
    public Builder<TClient, TUser> minFetchInterval(Duration interval) {
      this.minFetchInterval = interval;
      return this;
    }

    /**
     * The deadline for one discovery or key set request; {@link #DEFAULT_FETCH_TIMEOUT} by default.
     *
     * @param timeout the deadline, positive
     * @return this builder
     */
    public Builder<TClient, TUser> fetchTimeout(Duration timeout) {
      this.fetchTimeout = timeout;
      return this;
    }

    /**
     * The largest discovery document or key set accepted, 256 KiB by default.
     *
     * @param bytes the cap, positive
     * @return this builder
     */
    public Builder<TClient, TUser> maxResponseBytes(int bytes) {
      this.maxResponseBytes = bytes;
      return this;
    }

    /**
     * The transport for discovery and key set requests. Defaults to {@link SocketHttpTransport},
     * which refuses private networks.
     *
     * @param transport the transport
     * @return this builder
     */
    public Builder<TClient, TUser> transport(HttpTransport transport) {
      this.transport = transport;
      return this;
    }

    /**
     * Allows {@code http} to a literal loopback address, for tests.
     *
     * @param allow whether to allow it
     * @return this builder
     */
    public Builder<TClient, TUser> allowLoopbackHttp(boolean allow) {
      this.allowLoopbackHttp = allow;
      return this;
    }

    /**
     * Lets the default transport reach private networks, for an issuer inside one.
     *
     * @param allow whether to allow it
     * @return this builder
     */
    public Builder<TClient, TUser> allowPrivateNetwork(boolean allow) {
      this.allowPrivateNetwork = allow;
      return this;
    }

    /** Accepts a token without {@code typ}, as an ID token may be. */
    Builder<TClient, TUser> acceptUntyped(boolean accept) {
      this.acceptUntyped = accept;
      return this;
    }

    /**
     * Builds the client from a token's claims (usually by {@code client_id}). Required.
     *
     * @param projection the projection
     * @return this builder
     */
    public Builder<TClient, TUser> client(ClaimProjection<TClient> projection) {
      this.clients = projection;
      return this;
    }

    /**
     * Builds the user from a token's claims (usually by {@code sub}). Without it, tokens whose
     * {@code sub} is not the client id are refused.
     *
     * @param projection the projection
     * @return this builder
     */
    public Builder<TClient, TUser> user(ClaimProjection<TUser> projection) {
      this.users = projection;
      return this;
    }

    /**
     * Builds the reader.
     *
     * @return the reader
     * @throws IllegalArgumentException when the issuer or key set URL is unsafe, the issuer has a
     *     query, no client projection is set, an algorithm is unsupported, or a duration or limit
     *     is out of range
     */
    public JwksTokenReader<TClient, TUser> build() {
      DirectClient.checkEndpoint(issuer, allowLoopbackHttp);
      if (URI.create(issuer).getRawQuery() != null) {
        throw new IllegalArgumentException("the issuer cannot have a query");
      }
      if (jwksUri != null) {
        DirectClient.checkEndpoint(jwksUri, allowLoopbackHttp);
      }
      ClaimProjection<TClient> projection = clients;
      if (projection == null) {
        throw new IllegalArgumentException("a client projection is required");
      }
      if (algorithms.isEmpty() || !Jws.ALGORITHMS.containsAll(algorithms)) {
        throw new IllegalArgumentException("unsupported or empty algorithm list");
      }
      if (clientIdClaim.isEmpty() || tokenIdClaim.isEmpty()) {
        throw new IllegalArgumentException("claim names cannot be empty");
      }
      if (clockSkew.isNegative()
          || cacheMaxAge.isNegative()
          || maxStale.isNegative()
          || maxStale.compareTo(minFetchInterval) < 0
          || minFetchInterval.isNegative()
          || !fetchTimeout.isPositive()
          || maxResponseBytes <= 0) {
        throw new IllegalArgumentException("durations and limits must be in range");
      }
      HttpTransport chosen = transport;
      if (chosen == null) {
        chosen = SocketHttpTransport.builder().allowPrivateNetwork(allowPrivateNetwork).build();
      }
      return new JwksTokenReader<>(this, projection, chosen);
    }
  }
}
