package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpRequest;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.BiPredicate;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/**
 * Authenticates requests to a protected resource (RFC 6750, and RFC 9449 with a {@link
 * DpopVerifier}). Framework adapters such as the servlet filter call {@link #authenticate}; it
 * returns the verified token or throws an {@link OAuth2Exception} that carries the status and the
 * {@code WWW-Authenticate} challenge to answer with.
 *
 * <p>The credential comes from one {@code Authorization} header ({@code Bearer}, or {@code DPoP}
 * when DPoP is on), or else from a form-encoded {@code POST} body's single {@code access_token}
 * when the adapter passes the body. Two {@code Authorization} headers or an {@code access_token}
 * query parameter are {@code invalid_request}; no credential is {@code access_denied} (401, bare
 * challenge). The token reader decides validity; the server then refuses an expired token (with
 * {@link Builder#clockSkew}), a DPoP-bound token presented as {@code Bearer} or an unbound one as
 * {@code DPoP} ({@code invalid_token}), checks the proof for a bound token against the trusted
 * {@link Builder#origin} plus the request path, and finally the scope ({@code insufficient_scope},
 * 403).
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public final class ResourceServer<TClient extends Client, TUser extends User> {
  /** Default largest form body searched for an {@code access_token}, 16 KiB. */
  public static final int DEFAULT_MAX_TOKEN_BODY_BYTES = 16 * 1024;

  /** Default protection space in challenges. */
  public static final String DEFAULT_REALM = "Service";

  /** An RFC 6750 {@code Bearer} credential. */
  public static final Pattern BEARER_TOKEN =
      Pattern.compile("^ *[Bb][Ee][Aa][Rr][Ee][Rr] +([A-Za-z0-9._~+/-]+=*) *$");

  /** An RFC 9449 {@code DPoP} credential. */
  public static final Pattern DPOP_TOKEN =
      Pattern.compile("^ *[Dd][Pp][Oo][Pp] +([A-Za-z0-9._~+/-]+=*) *$");

  private final TokenReader<TClient, TUser> reader;
  private final @Nullable String origin;
  private final @Nullable DpopVerifier dpop;
  private final @Nullable Function<HttpRequest, String> dpopUrl;
  private final Scope requiredScope;
  private final @Nullable BiPredicate<Scope, Scope> scopeSatisfies;
  private final String realm;
  private final Duration clockSkew;
  private final Clock clock;
  private final int maxTokenBodyBytes;
  private final boolean acceptBoundTokensAsBearer;

  private ResourceServer(Builder<TClient, TUser> b) {
    this.reader = b.reader;
    this.origin = b.origin;
    this.dpop = b.dpop;
    this.dpopUrl = b.dpopUrl;
    this.requiredScope = b.requiredScope;
    this.scopeSatisfies = b.scopeSatisfies;
    this.realm = b.realm.replace("\\", "\\\\").replace("\"", "\\\"");
    this.clockSkew = b.clockSkew;
    this.clock = b.clock;
    this.maxTokenBodyBytes = b.maxTokenBodyBytes;
    this.acceptBoundTokensAsBearer = b.acceptBoundTokensAsBearer && b.dpop == null;
  }

  /**
   * A builder for a server that validates tokens with {@code reader}.
   *
   * @param reader the token reader
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the builder
   */
  public static <TClient extends Client, TUser extends User> Builder<TClient, TUser> builder(
      TokenReader<TClient, TUser> reader) {
    return new Builder<>(reader);
  }

  /**
   * Authenticates a request against the server's required scope.
   *
   * @param request the request: its method, target (path and query), headers, and the body when it
   *     is a form-encoded {@code POST} no larger than {@link Builder#maxTokenBodyBytes} plus one
   *     byte (otherwise an empty body)
   * @return the verified token
   * @throws OAuth2Exception the refusal, with its status and challenge
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the token reader or replay store fails
   */
  public Token<TClient, TUser> authenticate(HttpRequest request) throws Exception {
    return authenticate(request, requiredScope);
  }

  /**
   * Authenticates a request against a route's own required scope.
   *
   * @param request the request, as for {@link #authenticate(HttpRequest)}
   * @param required the scope this route needs
   * @return the verified token
   * @throws OAuth2Exception the refusal, with its status and challenge
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the token reader or replay store fails
   */
  public Token<TClient, TUser> authenticate(HttpRequest request, Scope required) throws Exception {
    List<String> authorization = request.headers().all("Authorization");
    if (authorization.size() > 1 || hasQueryParameter(request.uri(), "access_token")) {
      throw refusal(ErrorCode.Standard.INVALID_REQUEST, required);
    }
    String credential = null;
    boolean bound = false;
    if (authorization.size() == 1) {
      credential = match(BEARER_TOKEN, authorization.get(0));
      if (credential == null && dpop != null) {
        credential = match(DPOP_TOKEN, authorization.get(0));
        bound = credential != null;
      }
    }
    if (credential == null) {
      credential = formToken(request);
    }
    if (credential == null) {
      throw refusal(ErrorCode.Standard.ACCESS_DENIED, required);
    }
    if (Secret.isPlaceholder(credential)) {
      throw refusal(ErrorCode.Standard.INVALID_TOKEN, required);
    }
    Token<TClient, TUser> token = reader.getToken(credential);
    if (token == null
        || (bound != (token.confirmation() != null) && (bound || !acceptBoundTokensAsBearer))
        || Expiry.isStoredExpired(token.accessTokenExpiresAt(), clock.instant(), clockSkew)) {
      throw refusal(ErrorCode.Standard.INVALID_TOKEN, required);
    }
    TokenConfirmation confirmation = token.confirmation();
    DpopVerifier verifier = dpop;
    if (bound && confirmation != null && verifier != null) {
      List<String> proofs = request.headers().all("DPoP");
      if (proofs.size() != 1) {
        throw refusal(ErrorCode.Standard.INVALID_TOKEN, required);
      }
      String target = proofTarget(request);
      try {
        verifier.verify(
            proofs.get(0),
            new DpopVerifier.Target(
                request.method(), target, Secret.of(credential), confirmation.jkt()));
      } catch (OAuth2Exception e) {
        if (e.code() == ErrorCode.Standard.USE_DPOP_NONCE) {
          OAuth2Exception.Builder nonce =
              OAuth2Exception.builder(ErrorCode.Standard.USE_DPOP_NONCE)
                  .header(
                      "WWW-Authenticate",
                      "DPoP realm=\"" + realm + "\", algs=\"ES256\", error=\"use_dpop_nonce\"");
          e.headers().allValues("DPoP-Nonce").forEach(value -> nonce.header("DPoP-Nonce", value));
          throw nonce.build();
        }
        if (e.code() == ErrorCode.Standard.INVALID_DPOP_PROOF) {
          throw refusal(ErrorCode.Standard.INVALID_TOKEN, required);
        }
        throw e;
      }
    }
    try {
      Client.subject(token.client(), token.user());
    } catch (IllegalArgumentException e) {
      throw refusal(ErrorCode.Standard.INVALID_TOKEN, required);
    }
    if (!hasScope(token, required)) {
      throw refusal(ErrorCode.Standard.INSUFFICIENT_SCOPE, required);
    }
    return token;
  }

  /**
   * Authenticates a request and checks a route's conditions: the scope through {@link
   * #authenticate(HttpRequest, Scope)}, then {@link #authorize}.
   *
   * @param request the request, as for {@link #authenticate(HttpRequest)}
   * @param conditions the route's conditions; without a scope the server's required scope applies
   * @return the verified token
   * @throws OAuth2Exception the refusal: an authentication refusal, {@code insufficient_scope}, or
   *     {@code insufficient_permissions}
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the token reader or replay store fails
   */
  public Token<TClient, TUser> authenticate(HttpRequest request, RequireConditions conditions)
      throws Exception {
    Scope scope = conditions.scope();
    Token<TClient, TUser> token = authenticate(request, scope != null ? scope : requiredScope);
    authorize(token, conditions);
    return token;
  }

  /**
   * Throws unless an authenticated token meets every condition, for a handler that authenticates on
   * its own. A scope condition fails as {@code insufficient_scope} with its challenge; any other
   * failed condition is a 403 {@code insufficient_permissions} naming it, without a challenge.
   *
   * @param token the verified token
   * @param conditions the conditions
   * @return the token's {@link Authorization}
   * @throws OAuth2Exception when a condition is not met
   */
  public Authorization authorize(Token<TClient, TUser> token, RequireConditions conditions) {
    Scope scope = conditions.scope();
    if (scope != null && !hasScope(token, scope)) {
      throw refusal(ErrorCode.Standard.INSUFFICIENT_SCOPE, scope);
    }
    Authorization authorization = Authorization.of(token);
    AuthorizationFailure failure = authorization.unmet(conditions);
    if (failure != null) {
      throw OAuth2Exception.builder(ErrorCode.Standard.INSUFFICIENT_PERMISSIONS)
          .description(failure.description())
          .build();
    }
    return authorization;
  }

  /**
   * Whether a token's scope satisfies {@code required}, by the server's scope policy: an empty
   * requirement is always met, an empty or absent grant never meets one, and otherwise {@link
   * Builder#scopeSatisfies} decides (set containment by default).
   *
   * @param token the token
   * @param required the required scope
   * @return whether it is satisfied
   */
  public boolean hasScope(Token<TClient, TUser> token, Scope required) {
    if (required.isEmpty()) {
      return true;
    }
    Scope granted = token.scope();
    if (granted == null || granted.isEmpty()) {
      return false;
    }
    BiPredicate<Scope, Scope> satisfies = scopeSatisfies;
    return satisfies != null ? satisfies.test(granted, required) : granted.containsAll(required);
  }

  /**
   * The access token a request carries, by the rules {@link #authenticate} uses, without validating
   * it.
   *
   * @param request the request
   * @return the token, or {@code null} when there is none or the request is malformed
   */
  public @Nullable String accessToken(HttpRequest request) {
    List<String> authorization = request.headers().all("Authorization");
    if (authorization.size() > 1 || hasQueryParameter(request.uri(), "access_token")) {
      return null;
    }
    if (authorization.size() == 1) {
      String credential = match(BEARER_TOKEN, authorization.get(0));
      if (credential == null && dpop != null) {
        credential = match(DPOP_TOKEN, authorization.get(0));
      }
      if (credential != null) {
        return credential;
      }
    }
    return formToken(request);
  }

  /**
   * The largest form body {@link #authenticate} searches, for adapters that buffer it.
   *
   * @return the limit in bytes
   */
  public int maxTokenBodyBytes() {
    return maxTokenBodyBytes;
  }

  private String proofTarget(HttpRequest request) {
    Function<HttpRequest, String> resolve = dpopUrl;
    if (resolve != null) {
      String target = resolve.apply(request);
      if (target == null || target.isEmpty()) {
        throw new IllegalStateException("the DPoP URL resolver returned no target");
      }
      return target;
    }
    String path = request.uri().getRawPath();
    return origin + (path == null || path.isEmpty() ? "/" : path);
  }

  private @Nullable String formToken(HttpRequest request) {
    if (!request.method().equals("POST")
        || request.bodyLength() == 0
        || request.bodyLength() > maxTokenBodyBytes) {
      return null;
    }
    List<String> types = request.headers().all("Content-Type");
    if (types.size() != 1) {
      return null;
    }
    String type = types.get(0);
    int semicolon = type.indexOf(';');
    String media = (semicolon < 0 ? type : type.substring(0, semicolon)).trim();
    if (!media.toLowerCase(Locale.ROOT).equals("application/x-www-form-urlencoded")) {
      return null;
    }
    List<String> values = new ArrayList<>();
    for (Map.Entry<String, String> pair :
        FormUrl.parse(new String(request.body(), StandardCharsets.UTF_8))) {
      if (pair.getKey().equals("access_token")) {
        values.add(pair.getValue());
      }
    }
    return values.size() == 1 ? match(BEARER_TOKEN, "Bearer " + values.get(0)) : null;
  }

  private static boolean hasQueryParameter(URI uri, String name) {
    String query = uri.getRawQuery();
    if (query == null) {
      return false;
    }
    for (Map.Entry<String, String> pair : FormUrl.parse(query)) {
      if (pair.getKey().equals(name)) {
        return true;
      }
    }
    return false;
  }

  private static @Nullable String match(Pattern pattern, String field) {
    Matcher m = pattern.matcher(field);
    return m.matches() ? m.group(1) : null;
  }

  /**
   * The refusal of a request that carries no credential: {@code access_denied} with a bare
   * challenge, as {@link #authenticate} throws it. For an adapter whose framework decides later
   * that a request needed authentication, such as a Spring Security entry point.
   *
   * @return the refusal
   */
  public OAuth2Exception unauthenticated() {
    return refusal(ErrorCode.Standard.ACCESS_DENIED, requiredScope);
  }

  private OAuth2Exception refusal(ErrorCode.Standard code, Scope required) {
    OAuth2Exception plain = OAuth2Exception.builder(code).build();
    OAuth2Exception.Builder out = OAuth2Exception.builder(code);
    if (code.status() == 401 || code.status() == 403) {
      out.header(
          "WWW-Authenticate",
          challenge(
              code,
              plain.description(),
              code == ErrorCode.Standard.INSUFFICIENT_SCOPE ? required.toString() : ""));
    }
    return out.build();
  }

  /** RFC 6750 section 3, then the RFC 9449 challenge when DPoP is on (spec/errors.yaml). */
  String challenge(ErrorCode.Standard code, String description, String scope) {
    String text = challengeDescription(description);
    String scopeParam = challengeScope(scope) ? scope : "";
    String out = "Bearer " + params(code, code.bearerChallenge(), text, scopeParam, null);
    if (dpop != null) {
      out += ", DPoP " + params(code, code.dpopChallenge(), text, scopeParam, "algs=\"ES256\"");
    }
    return out;
  }

  private String params(
      ErrorCode.Standard code,
      boolean named,
      String description,
      String scope,
      @Nullable String extra) {
    StringBuilder out = new StringBuilder("realm=\"").append(realm).append('"');
    if (extra != null) {
      out.append(", ").append(extra);
    }
    if (named) {
      out.append(", error=\"").append(code.value()).append('"');
      if (!description.isEmpty()) {
        out.append(", error_description=\"").append(description).append('"');
      }
    }
    if (!scope.isEmpty()) {
      out.append(", scope=\"").append(scope).append('"');
    }
    return out.toString();
  }

  private static String challengeDescription(String text) {
    StringBuilder out = new StringBuilder();
    text.codePoints()
        .forEach(c -> {
          if (c < 0x20 || c == 0x7f) {
            return;
          }
          if (c == '"') {
            out.append('\'');
          } else if (c == '\\' || c > 0x7e) {
            out.append('?');
          } else {
            out.append((char) c);
          }
        });
    return out.toString();
  }

  private static boolean challengeScope(String scope) {
    if (scope.isEmpty()) {
      return false;
    }
    return scope
        .chars()
        .allMatch(c -> c == ' ' || (c >= 0x21 && c != '"' && c != '\\' && c <= 0x7e));
  }

  @Override
  public String toString() {
    return "ResourceServer[" + reader + "]";
  }

  /**
   * Builds a {@link ResourceServer}.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public static final class Builder<TClient extends Client, TUser extends User> {
    private final TokenReader<TClient, TUser> reader;
    private @Nullable String origin;
    private @Nullable DpopVerifier dpop;
    private @Nullable Function<HttpRequest, String> dpopUrl;
    private Scope requiredScope = Scope.EMPTY;
    private @Nullable BiPredicate<Scope, Scope> scopeSatisfies;
    private String realm = DEFAULT_REALM;
    private Duration clockSkew = Duration.ZERO;
    private Clock clock = Clock.systemUTC();
    private int maxTokenBodyBytes = DEFAULT_MAX_TOKEN_BODY_BYTES;
    private boolean acceptBoundTokensAsBearer;

    private Builder(TokenReader<TClient, TUser> reader) {
      this.reader = reader;
    }

    /**
     * This resource's public origin, such as {@code https://api.example.com}, from trusted
     * configuration. A DPoP proof's {@code htu} must name it plus the request path; the request's
     * own {@code Host} is never trusted for it. Required with {@link #dpop} unless {@link #dpopUrl}
     * is set.
     *
     * @param origin the origin
     * @return this builder
     */
    public Builder<TClient, TUser> origin(String origin) {
      this.origin = origin;
      return this;
    }

    /**
     * Accepts DPoP-bound tokens under the {@code DPoP} scheme, each with a proof this verifier
     * accepts. Challenges then name both schemes. Without it the {@code DPoP} scheme is not read,
     * and a bound token is refused rather than accepted as a bearer token unless {@link
     * #acceptBoundTokensAsBearer} is set.
     *
     * @param verifier the verifier
     * @return this builder
     */
    public Builder<TClient, TUser> dpop(DpopVerifier verifier) {
      this.dpop = verifier;
      return this;
    }

    /**
     * Accepts a DPoP-bound token (one with a {@link Token#confirmation()}, the {@code cnf.jkt}
     * claim) presented as {@code Bearer} when {@link #dpop} is not set. Off by default: a bound
     * token is meant to be used only with a proof of its key (RFC 9449 section 7.1), so a stolen
     * one must not work as a plain bearer token. Ignored with {@link #dpop}, which always refuses
     * it.
     *
     * @param accept whether to accept bound tokens as bearer tokens
     * @return this builder
     */
    public Builder<TClient, TUser> acceptBoundTokensAsBearer(boolean accept) {
      this.acceptBoundTokensAsBearer = accept;
      return this;
    }

    /**
     * Resolves the public URL a proof must name, for a deployment whose proxy rewrites paths. It
     * must not trust the request's {@code Host} or forwarded headers without checking them.
     *
     * @param resolve the resolver
     * @return this builder
     */
    public Builder<TClient, TUser> dpopUrl(Function<HttpRequest, String> resolve) {
      this.dpopUrl = resolve;
      return this;
    }

    /**
     * The scope every request needs, empty by default.
     *
     * @param scope the scope
     * @return this builder
     */
    public Builder<TClient, TUser> requiredScope(Scope scope) {
      this.requiredScope = scope;
      return this;
    }

    /**
     * Decides whether a granted scope satisfies a required one, for scopes that form a hierarchy.
     * Called only with a non-empty requirement and a non-empty grant.
     *
     * @param satisfies the policy, given the granted then the required scope
     * @return this builder
     */
    public Builder<TClient, TUser> scopeSatisfies(BiPredicate<Scope, Scope> satisfies) {
      this.scopeSatisfies = satisfies;
      return this;
    }

    /**
     * The protection space named in challenges; {@code Service} by default.
     *
     * @param realm printable ASCII
     * @return this builder
     */
    public Builder<TClient, TUser> realm(String realm) {
      this.realm = realm;
      return this;
    }

    /**
     * The leeway on the token's expiry, none by default. This is the one expiry check every
     * reader's result passes through.
     *
     * @param skew the leeway, not negative
     * @return this builder
     */
    public Builder<TClient, TUser> clockSkew(Duration skew) {
      this.clockSkew = skew;
      return this;
    }

    /**
     * The clock for expiry checks.
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder<TClient, TUser> clock(Clock clock) {
      this.clock = clock;
      return this;
    }

    /**
     * The largest form body searched for an {@code access_token}; {@link
     * #DEFAULT_MAX_TOKEN_BODY_BYTES} by default. A larger body counts as carrying no token.
     *
     * @param bytes the limit, positive
     * @return this builder
     */
    public Builder<TClient, TUser> maxTokenBodyBytes(int bytes) {
      this.maxTokenBodyBytes = bytes;
      return this;
    }

    /**
     * Builds the server.
     *
     * @return the server
     * @throws IllegalArgumentException when the realm is not printable ASCII, the skew is negative,
     *     the body limit is not positive, or DPoP is on without a valid public origin or a URL
     *     resolver
     */
    public ResourceServer<TClient, TUser> build() {
      if (realm.chars().anyMatch(c -> c < 0x20 || c > 0x7e)) {
        throw new IllegalArgumentException("the realm must be printable ASCII");
      }
      if (clockSkew.isNegative() || maxTokenBodyBytes <= 0) {
        throw new IllegalArgumentException("the clock skew and body limit must be in range");
      }
      if (origin != null) {
        origin = publicOrigin(origin);
      }
      if (dpop != null && dpopUrl == null && origin == null) {
        throw new IllegalArgumentException("DPoP needs the resource's public origin");
      }
      return new ResourceServer<>(this);
    }

    private static String publicOrigin(String raw) {
      URI uri;
      try {
        uri = new URI(raw);
      } catch (java.net.URISyntaxException e) {
        throw new IllegalArgumentException("invalid public origin", e);
      }
      String path = uri.getRawPath();
      if (!("https".equals(uri.getScheme()) || "http".equals(uri.getScheme()))
          || uri.getRawAuthority() == null
          || uri.getHost() == null
          || uri.getRawUserInfo() != null
          || uri.getRawQuery() != null
          || uri.getRawFragment() != null
          || raw.endsWith("?")
          || raw.endsWith("#")
          || (path != null && !path.isEmpty() && !path.equals("/"))) {
        throw new IllegalArgumentException("a public origin is scheme://host[:port]");
      }
      return uri.getScheme() + "://" + uri.getRawAuthority();
    }
  }
}
