package com.udibo.oauth2;

import com.udibo.oauth2.crypto.Crypto;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * The OAuth 2.0 token exchange grant (RFC 8693). An authenticated client trades an access token
 * this server issued (the subject token) for a new access token that never carries more scope, a
 * later expiry or a different resource than the policy allows. Only {@value #ACCESS_TOKEN_TYPE} is
 * accepted as a subject or actor token type and as the requested type. No refresh token is issued.
 *
 * <p><strong>Delegation is the default.</strong> The issued token names its actor in {@code act}:
 * the subject of an {@code actor_token} issued to the authenticated client, or the authenticated
 * client itself when no actor token is sent. An actor token that was itself issued by token
 * exchange is refused. A subject token must have a user. An existing {@code act} chain is nested,
 * never flattened, and bounded by {@link Builder#maxActorDepth}. A token without a new {@code act}
 * is issued only when the {@link Builder#impersonation} hook allows it.
 *
 * <p><strong>Attenuation.</strong> A requested scope must be held by the subject token (and the
 * actor token, when one is presented); without one, the subject's scope is used. The token policy
 * may narrow it but never widen it. The expiry is no later than the subject's and the actor's.
 * {@code resource} and {@code audience} name one absolute URI, checked by the {@link
 * Builder#resourceIndicators} policy when the grant has one; without it, the subject's resource
 * binding is inherited.
 *
 * <p><strong>Storage.</strong> The token store must persist {@link Token#actor()} and {@link
 * Token#exchangedFrom()}, and treat a token as revoked once the token it was exchanged from is
 * revoked. The grant reads the saved token back and refuses it when either was lost; {@code
 * TokenExchangeContract} in the testing artifact checks a store. A subject token's {@code may_act}
 * is enforced from both stored and signed claims. Every signed subject token is verified with
 * {@link Builder#signingKeys} and refused with {@code server_error} without them.
 *
 * {@snippet class="com.udibo.oauth2.snippets.GrantSnippets" region="token-exchange"}
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc8693">RFC 8693</a>
 */
public final class TokenExchangeGrant<TClient extends Client, TUser extends User>
    implements Grant<TClient, TUser, GrantServices<TClient, TUser>> {
  /** The grant type. */
  public static final String GRANT_TYPE = GrantType.Standard.TOKEN_EXCHANGE.value();

  /** The RFC 8693 token type identifier for an OAuth 2.0 access token. */
  public static final String ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

  /**
   * Parameters a token exchange request may carry at most once. {@code resource} and {@code
   * audience} are left to the grant, which refuses repeats with {@code invalid_target}.
   */
  public static final List<String> PARAMETERS =
      List.of(
          "subject_token",
          "subject_token_type",
          "actor_token",
          "actor_token_type",
          "requested_token_type",
          "scope");

  /** {@link Builder#maxActorDepth}'s default. */
  public static final int DEFAULT_MAX_ACTOR_DEPTH = 4;

  /** The largest {@link Builder#maxActorDepth}. */
  public static final int MAX_ACTOR_DEPTH_LIMIT = 8;

  private static final System.Logger LOG = System.getLogger("com.udibo.oauth2");

  /**
   * Decides a delegation or impersonation question about an exchange.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  @FunctionalInterface
  public interface ExchangePolicy<TClient extends Client, TUser extends User> {
    /**
     * Decides.
     *
     * @param context the exchange
     * @return {@code true} to allow
     * @throws Exception when the decision cannot be made
     */
    boolean allows(TokenExchangeContext<TClient, TUser> context) throws Exception;
  }

  /**
   * Decides whether a client that presented no secret may exchange tokens.
   *
   * @param <TClient> the application's client type
   */
  @FunctionalInterface
  public interface PublicClientPolicy<TClient extends Client> {
    /**
     * Decides.
     *
     * @param client the client
     * @return {@code true} to admit it
     * @throws Exception when the decision cannot be made
     */
    boolean admits(TClient client) throws Exception;
  }

  /**
   * Receives every exchange outcome, for audit.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  @FunctionalInterface
  public interface ExchangeAudit<TClient extends Client, TUser extends User> {
    /**
     * Records an outcome. An exception is logged and never changes the outcome.
     *
     * @param event the outcome
     * @throws Exception when it cannot be recorded
     */
    void onExchange(TokenExchangeEvent<TClient, TUser> event) throws Exception;
  }

  private final GrantSettings settings;
  private final @Nullable ResourcePolicy<TClient, TUser> resourcePolicy;
  private final int maxActorDepth;
  private final @Nullable String issuer;
  private final @Nullable String allowMissingSubjectExpiryForIssuer;
  private final @Nullable ExchangePolicy<TClient, TUser> mayAct;
  private final @Nullable ExchangePolicy<TClient, TUser> impersonation;
  private final @Nullable PublicClientPolicy<TClient> allowPublicClient;
  private final @Nullable ExchangeAudit<TClient, TUser> onExchange;
  private final @Nullable SigningKeyProvider signingKeys;

  private TokenExchangeGrant(Builder<TClient, TUser> b) {
    this.settings = new GrantSettings(false, b.clock);
    this.resourcePolicy = b.resourcePolicy;
    this.maxActorDepth = b.maxActorDepth;
    this.issuer = b.issuer;
    this.allowMissingSubjectExpiryForIssuer = b.allowMissingSubjectExpiryForIssuer;
    this.mayAct = b.mayAct;
    this.impersonation = b.impersonation;
    this.allowPublicClient = b.allowPublicClient;
    this.onExchange = b.onExchange;
    this.signingKeys = b.signingKeys;
  }

  /**
   * A builder with the defaults: delegation only, confidential clients only, an actor depth of
   * {@value #DEFAULT_MAX_ACTOR_DEPTH}, no resource indicators and the system clock.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the builder
   */
  public static <TClient extends Client, TUser extends User> Builder<TClient, TUser> builder() {
    return new Builder<>();
  }

  @Override
  public String grantType() {
    return GRANT_TYPE;
  }

  /** An exchange records no new authentication event, so it issues no ID token. */
  @Override
  public boolean issuesIdToken() {
    return false;
  }

  @Override
  public String issuedTokenType() {
    return ACCESS_TOKEN_TYPE;
  }

  @Override
  public List<String> singletonParameters() {
    return PARAMETERS;
  }

  /**
   * The settings. Refresh tokens are never allowed.
   *
   * @return the settings
   */
  public GrantSettings settings() {
    return settings;
  }

  /**
   * The most {@code act} levels an issued token may carry.
   *
   * @return the depth
   */
  public int maxActorDepth() {
    return maxActorDepth;
  }

  /**
   * The policy deciding the RFC 8707 resource bound to each token, or {@code null} when resource
   * indicators are off.
   *
   * @return the policy, or {@code null}
   */
  public @Nullable ResourcePolicy<TClient, TUser> resourcePolicy() {
    return resourcePolicy;
  }

  /**
   * Authenticates the client. A request without a client secret is refused unless {@link
   * Builder#allowPublicClient} admits the client.
   *
   * @throws OAuth2Exception {@code invalid_client} when authentication fails or a public client is
   *     not admitted
   */
  @Override
  public AuthenticatedClient<TClient> authenticateClient(
      TokenRequest request, GrantServices<TClient, TUser> services) throws Exception {
    AuthenticatedClient<TClient> authenticated =
        ClientAuthentication.authenticateRequest(
            request.request(), request.body(), services.clientService());
    PublicClientPolicy<TClient> admit = allowPublicClient;
    if (!authenticated.method().authenticated()
        && (admit == null || !admit.admits(authenticated.client()))) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_CLIENT, "client authentication failed");
    }
    return authenticated;
  }

  /**
   * Exchanges a subject token for a new access token.
   *
   * @throws OAuth2Exception {@code invalid_request} for a missing or unsupported parameter or token
   *     type; {@code invalid_request} when the subject or actor token is not active, the actor
   *     token was issued to another client, {@code may_act} or the {@code mayAct} hook refuses the
   *     actor, or the {@code act} chain would be too deep; {@code invalid_scope} when the scope
   *     exceeds the subject's or actor's; {@code invalid_target} for a malformed, conflicting or
   *     refused target; {@code server_error} when storage drops the actor or exchange link
   */
  @Override
  public IssuedToken<TClient, TUser> token(
      TokenRequest request,
      GrantServices<TClient, TUser> services,
      AuthenticatedClient<TClient> authenticated,
      TokenRequestBinding binding)
      throws Exception {
    TClient client = authenticated.client();
    Audit<TClient, TUser> audit = new Audit<>();
    IssuedToken<TClient, TUser> token;
    try {
      token = exchange(request, services, client, binding, audit);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      emit(audit.event(false, client, null, e));
      throw e;
    }
    emit(audit.event(true, client, token.token().accessTokenExpiresAt(), null));
    return token;
  }

  private void emit(TokenExchangeEvent<TClient, TUser> event) throws InterruptedException {
    ExchangeAudit<TClient, TUser> hook = onExchange;
    if (hook == null) {
      return;
    }
    try {
      hook.onExchange(event);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      LOG.log(
          System.Logger.Level.ERROR,
          "[udibo-oauth2] token exchange audit hook failed: " + e.getClass().getName());
    }
  }

  private IssuedToken<TClient, TUser> exchange(
      TokenRequest request,
      GrantServices<TClient, TUser> services,
      TClient client,
      TokenRequestBinding binding,
      Audit<TClient, TUser> audit)
      throws Exception {
    Form body = request.body();
    TokenStore<TClient, TUser> tokenService = services.tokenService();
    String subjectToken = singleString(body, "subject_token");
    String subjectTokenType = singleString(body, "subject_token_type");
    if (subjectToken == null || subjectTokenType == null) {
      throw invalidRequest("subject_token and subject_token_type are required");
    }
    if (!subjectTokenType.equals(ACCESS_TOKEN_TYPE)) {
      throw invalidRequest("unsupported subject_token_type");
    }
    String actorTokenValue = singleString(body, "actor_token");
    String actorTokenType = singleString(body, "actor_token_type");
    if ((actorTokenValue == null) != (actorTokenType == null)) {
      throw invalidRequest("actor_token and actor_token_type must be sent together");
    }
    if (actorTokenType != null && !actorTokenType.equals(ACCESS_TOKEN_TYPE)) {
      throw invalidRequest("unsupported actor_token_type");
    }
    String requestedType = singleString(body, "requested_token_type");
    if (requestedType != null && !requestedType.equals(ACCESS_TOKEN_TYPE)) {
      throw invalidRequest("unsupported requested_token_type");
    }
    String requestedResource = requestedTarget(body);

    Instant now = settings.clock().instant();
    Token<TClient, TUser> subject =
        Secret.isPlaceholder(subjectToken) ? null : tokenService.getToken(subjectToken);
    if (subject == null || !isActive(subject, now)) {
      throw invalidRequest("invalid token exchange");
    }
    audit.subjectClientId = subject.client().id();
    audit.exchangedFrom = Crypto.sha256Hex(subjectToken);
    TUser user = subject.user();
    audit.user = user;
    if (user == null) {
      throw invalidRequest("invalid token exchange");
    }
    assertProofHolder(subject, binding);

    Token<TClient, TUser> actorToken = null;
    ActorClaim actor;
    if (actorTokenValue != null) {
      Token<TClient, TUser> resolved =
          Secret.isPlaceholder(actorTokenValue) ? null : tokenService.getToken(actorTokenValue);
      if (resolved == null || !isActive(resolved, now)) {
        throw invalidRequest("invalid token exchange");
      }
      if (!resolved.client().id().equals(client.id())) {
        throw invalidRequest("invalid token exchange");
      }
      if (resolved.actor() != null || resolved.exchangedFrom() != null) {
        throw invalidRequest("invalid token exchange");
      }
      assertProofHolder(resolved, binding);
      actorToken = resolved;
      actor = new ActorClaim(Client.subject(resolved.client(), resolved.user()), client.id(), null);
    } else {
      actor = new ActorClaim(client.id(), client.id(), null);
    }
    if (subject.actor() != null) {
      actor = new ActorClaim(actor.sub(), actor.clientId(), subject.actor());
    }
    audit.actor = actor;
    if (actorDepth(actor) > maxActorDepth) {
      throw invalidRequest("invalid token exchange");
    }

    Scope scope = attenuatedScope(body, client, user, subject, actorToken, services.tokenPolicy());
    audit.scope = scope;

    String resource = requestedResource != null ? requestedResource : subject.resource();
    ResourcePolicy<TClient, TUser> policy = resourcePolicy;
    if (policy != null) {
      if (!policy.acceptedResource(
          client, user, resource, scope, new ResourcePolicyContext(GRANT_TYPE))) {
        throw invalidTarget("invalid resource");
      }
    } else if (requestedResource != null) {
      throw invalidTarget("invalid resource");
    }
    audit.resource = resource;

    TokenExchangeContext<TClient, TUser> context =
        new TokenExchangeContext<>(client, subject, actorToken, actor, scope, resource);
    assertMayAct(subject.claims(), actor);
    if (subjectToken.split("\\.", -1).length == 3) {
      assertMayAct(signedSubjectClaims(subjectToken), actor);
    }
    ExchangePolicy<TClient, TUser> mayActHook = mayAct;
    if (mayActHook != null && !mayActHook.allows(context)) {
      throw invalidRequest("invalid token exchange");
    }
    ExchangePolicy<TClient, TUser> impersonationHook = impersonation;
    boolean impersonate = impersonationHook != null && impersonationHook.allows(context);
    ActorClaim issuedActor = impersonate ? subject.actor() : actor;
    audit.actor = issuedActor;

    IssuedToken<TClient, TUser> generated =
        Grants.generateToken(
            settings,
            services.tokenPolicy(),
            services.tokenGenerator(),
            GenerateTokenRequest.<TClient, TUser>builder(client)
                .user(user)
                .scope(scope)
                .authenticationContext(subject.authenticationContext())
                .familyExpiresAt(
                    earliest(
                        subject.accessTokenExpiresAt(),
                        actorToken == null ? null : actorToken.accessTokenExpiresAt()))
                .resource(resource)
                .extensions(new AccessTokenExtensions(issuedActor, binding.confirmation()))
                .build());
    Token<TClient, TUser> issued =
        generated.token().toBuilder().exchangedFrom(audit.exchangedFrom).build();
    IssuedToken<TClient, TUser> token = new IssuedToken.Access<>(issued);
    request.prepare(issued);
    IssuedToken<TClient, TUser> saved = Grants.saveIssuedToken(tokenService, token);
    assertStored(tokenService, saved.token(), issued, resource);
    return saved;
  }

  private @Nullable String requestedTarget(Form body) {
    String resource = Grants.resourceIndicatorOf(body);
    List<String> audiences = body.all("audience");
    if (audiences.isEmpty()) {
      return resource;
    }
    String[] pairs = new String[audiences.size() * 2];
    for (int i = 0; i < audiences.size(); i++) {
      pairs[2 * i] = "resource";
      pairs[2 * i + 1] = audiences.get(i);
    }
    String audience = Grants.resourceIndicatorOf(Form.of(pairs));
    if (resource != null && !resource.equals(audience)) {
      throw invalidTarget("resource and audience disagree");
    }
    return audience;
  }

  private static <TClient extends Client, TUser extends User> boolean within(
      @Nullable Scope scope,
      Token<TClient, TUser> subject,
      @Nullable Token<TClient, TUser> actorToken) {
    if (scope == null || scope.isEmpty()) {
      return true;
    }
    Scope held = subject.scope();
    if (held == null || !held.containsAll(scope)) {
      return false;
    }
    if (actorToken == null) {
      return true;
    }
    Scope actorHeld = actorToken.scope();
    return actorHeld != null && actorHeld.containsAll(scope);
  }

  private @Nullable Scope attenuatedScope(
      Form body,
      TClient client,
      TUser user,
      Token<TClient, TUser> subject,
      @Nullable Token<TClient, TUser> actorToken,
      TokenPolicy<TClient, TUser> tokenPolicy)
      throws Exception {
    Scope requested = Grants.parseScope(body.first("scope"));
    if (requested == null) {
      requested = subject.scope();
    }
    if (!within(requested, subject, actorToken)) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_SCOPE, "invalid scope");
    }
    Scope accepted = Grants.acceptScope(client, user, requested, tokenPolicy);
    if (!within(accepted, subject, actorToken)) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_SCOPE, "invalid scope");
    }
    return accepted;
  }

  private Map<String, @Nullable Object> signedSubjectClaims(String subjectToken) throws Exception {
    SigningKeyProvider keys = signingKeys;
    if (keys == null) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR,
          "a signed subject_token needs signingKeys to check may_act");
    }
    for (Map<String, Object> key : keys.publicJwks()) {
      Optional<Map<String, @Nullable Object>> claims =
          SigningKey.verifyJwt(subjectToken, key, settings.clock(), false);
      if (claims.isPresent()) {
        // verifyJwt checked the signature and any present exp.
        String allowed = allowMissingSubjectExpiryForIssuer;
        if (!claims.get().containsKey("exp")
            && (allowed == null
                || allowed
                    .codePoints()
                    .allMatch(c -> (c >= 9 && c <= 13) || Character.isSpaceChar(c) || c == 0xfeff)
                || !allowed.equals(claims.get().get("iss")))) {
          break;
        }
        return claims.get();
      }
    }
    throw invalidRequest("invalid token exchange");
  }

  private void assertMayAct(Map<String, @Nullable Object> claims, ActorClaim actor) {
    if (!claims.containsKey("may_act")) {
      return;
    }
    if (!(claims.get("may_act") instanceof Map<?, ?> mayActClaim)) {
      throw invalidRequest("invalid token exchange");
    }
    for (Map.Entry<?, ?> entry : mayActClaim.entrySet()) {
      Object value = entry.getValue();
      boolean matches =
          switch (String.valueOf(entry.getKey())) {
            case "sub" -> actor.sub().equals(value);
            case "client_id" -> actor.clientId().equals(value);
            case "iss" -> issuer != null && issuer.equals(value);
            default -> false;
          };
      if (!matches) {
        throw invalidRequest("invalid token exchange");
      }
    }
  }

  private static <TClient extends Client, TUser extends User> boolean kept(
      Token<TClient, TUser> token, Token<TClient, TUser> issued, @Nullable String resource) {
    TokenConfirmation got = token.confirmation();
    TokenConfirmation want = issued.confirmation();
    return Objects.equals(token.actor(), issued.actor())
        && Objects.equals(token.exchangedFrom(), issued.exchangedFrom())
        && Objects.equals(got == null ? null : got.jkt(), want == null ? null : want.jkt())
        && Objects.equals(token.resource(), resource);
  }

  private static <TClient extends Client, TUser extends User> void assertStored(
      TokenStore<TClient, TUser> tokenService,
      Token<TClient, TUser> saved,
      Token<TClient, TUser> issued,
      @Nullable String resource)
      throws Exception {
    if (!kept(saved, issued, resource)) {
      revokeRefused(tokenService, saved);
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR, "token storage did not preserve the exchange");
    }
    Token<TClient, TUser> readBack = tokenService.getToken(saved.accessToken().expose());
    if (readBack == null) {
      throw invalidGrant("grant was revoked");
    }
    if (!kept(readBack, issued, resource)) {
      revokeRefused(tokenService, saved);
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR, "token storage did not preserve the exchange");
    }
  }

  private static <TClient extends Client, TUser extends User> void revokeRefused(
      TokenStore<TClient, TUser> tokenService, Token<TClient, TUser> token)
      throws InterruptedException {
    try {
      tokenService.revoke(token.accessToken().expose(), TokenTypeHint.ACCESS_TOKEN);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      LOG.log(
          System.Logger.Level.ERROR,
          "[udibo-oauth2] could not revoke a token refused at its exchange read-back: "
              + e.getClass().getName());
    }
  }

  private static void assertProofHolder(Token<?, ?> token, TokenRequestBinding binding) {
    TokenConfirmation bound = token.confirmation();
    if (bound == null) {
      return;
    }
    TokenConfirmation presented = binding.confirmation();
    if (presented == null || !bound.jkt().equals(presented.jkt())) {
      throw invalidRequest("invalid token exchange");
    }
  }

  private static int actorDepth(@Nullable ActorClaim actor) {
    int depth = 0;
    for (ActorClaim level = actor; level != null; level = level.act()) {
      depth++;
    }
    return depth;
  }

  private static @Nullable String singleString(Form body, String name) {
    List<String> values = body.all(name);
    if (values.isEmpty()) {
      return null;
    }
    String value = values.get(0);
    if (value.isEmpty()) {
      throw invalidRequest("invalid " + name);
    }
    return value;
  }

  private static boolean isActive(Token<?, ?> token, Instant now) {
    Instant expiresAt = token.accessTokenExpiresAt();
    return expiresAt == null || expiresAt.isAfter(now);
  }

  private static @Nullable Instant earliest(@Nullable Instant a, @Nullable Instant b) {
    if (a == null) {
      return b;
    }
    if (b == null) {
      return a;
    }
    return a.isBefore(b) ? a : b;
  }

  private static OAuth2Exception invalidRequest(String description) {
    return OAuth2Exception.of(ErrorCode.Standard.INVALID_REQUEST, description);
  }

  private static OAuth2Exception invalidGrant(String description) {
    return OAuth2Exception.of(ErrorCode.Standard.INVALID_GRANT, description);
  }

  private static OAuth2Exception invalidTarget(String description) {
    return OAuth2Exception.of(ErrorCode.Standard.INVALID_TARGET, description);
  }

  // What the exchange resolved so far, for the audit event.
  private static final class Audit<TClient extends Client, TUser extends User> {
    @Nullable TUser user;
    @Nullable String subjectClientId;
    @Nullable ActorClaim actor;
    @Nullable Scope scope;
    @Nullable String resource;
    @Nullable String exchangedFrom;

    TokenExchangeEvent<TClient, TUser> event(
        boolean issued, TClient client, @Nullable Instant expiresAt, @Nullable Exception error) {
      return new TokenExchangeEvent<>(
          issued,
          client,
          user,
          subjectClientId,
          actor,
          scope,
          resource,
          exchangedFrom,
          expiresAt,
          error);
    }
  }

  /**
   * Builds a {@link TokenExchangeGrant}.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public static final class Builder<TClient extends Client, TUser extends User> {
    private Clock clock = Clock.systemUTC();
    private @Nullable ResourcePolicy<TClient, TUser> resourcePolicy;
    private int maxActorDepth = DEFAULT_MAX_ACTOR_DEPTH;
    private @Nullable String issuer;
    private @Nullable String allowMissingSubjectExpiryForIssuer;
    private @Nullable ExchangePolicy<TClient, TUser> mayAct;
    private @Nullable ExchangePolicy<TClient, TUser> impersonation;
    private @Nullable PublicClientPolicy<TClient> allowPublicClient;
    private @Nullable ExchangeAudit<TClient, TUser> onExchange;
    private @Nullable SigningKeyProvider signingKeys;

    private Builder() {}

    /**
     * Sets the clock token expiry is checked against.
     *
     * @param value the clock
     * @return this builder
     */
    public Builder<TClient, TUser> clock(Clock value) {
      this.clock = Objects.requireNonNull(value, "clock");
      return this;
    }

    /**
     * Opts issuance into single-resource indicators (RFC 8707), each decided by this policy with
     * the grant type {@link TokenExchangeGrant#GRANT_TYPE}. Without one, {@code resource} and
     * {@code audience} are refused and the subject token's binding is inherited.
     *
     * @param value the policy
     * @return this builder
     */
    public Builder<TClient, TUser> resourceIndicators(ResourcePolicy<TClient, TUser> value) {
      this.resourcePolicy = Objects.requireNonNull(value, "resourceIndicators");
      return this;
    }

    /**
     * Sets the most {@code act} levels an issued token may carry. An exchange that would exceed it
     * is refused with {@code invalid_request}.
     *
     * @param value from 1 to {@value TokenExchangeGrant#MAX_ACTOR_DEPTH_LIMIT}
     * @return this builder
     * @throws IllegalArgumentException when out of range
     */
    public Builder<TClient, TUser> maxActorDepth(int value) {
      if (value < 1 || value > MAX_ACTOR_DEPTH_LIMIT) {
        throw new IllegalArgumentException(
            "maxActorDepth must be an integer from 1 to " + MAX_ACTOR_DEPTH_LIMIT);
      }
      this.maxActorDepth = value;
      return this;
    }

    /**
     * Sets the authorization server's issuer, compared with a {@code may_act.iss}. A subject token
     * whose {@code may_act} names an issuer is refused without it.
     *
     * @param value the issuer
     * @return this builder
     */
    public Builder<TClient, TUser> issuer(String value) {
      this.issuer = Objects.requireNonNull(value, "issuer");
      return this;
    }

    /**
     * Permits a signed subject token without {@code exp} only for an exact match to this nonblank
     * verified issuer. A present {@code exp} must be valid and in the future.
     *
     * @param value the issuer, or a blank string to require expiry for every issuer
     * @return this builder
     */
    public Builder<TClient, TUser> allowMissingSubjectExpiryForIssuer(String value) {
      this.allowMissingSubjectExpiryForIssuer =
          Objects.requireNonNull(value, "allowMissingSubjectExpiryForIssuer");
      return this;
    }

    /**
     * Adds a delegation policy. Only {@code true} lets the exchange proceed; a subject token's
     * {@code may_act} is checked first and cannot be overridden here.
     *
     * @param value the policy
     * @return this builder
     */
    public Builder<TClient, TUser> mayAct(ExchangePolicy<TClient, TUser> value) {
      this.mayAct = Objects.requireNonNull(value, "mayAct");
      return this;
    }

    /**
     * Allows impersonation: when the policy answers {@code true}, the issued token carries no new
     * {@code act} and speaks only as the subject. Without it, only delegated tokens are issued.
     *
     * @param value the policy
     * @return this builder
     */
    public Builder<TClient, TUser> impersonation(ExchangePolicy<TClient, TUser> value) {
      this.impersonation = Objects.requireNonNull(value, "impersonation");
      return this;
    }

    /**
     * Admits clients that present no secret. Without it, only confidential clients may exchange.
     *
     * @param value the policy
     * @return this builder
     */
    public Builder<TClient, TUser> allowPublicClient(PublicClientPolicy<TClient> value) {
      this.allowPublicClient = Objects.requireNonNull(value, "allowPublicClient");
      return this;
    }

    /**
     * Sets the audit hook, called once for every exchange, issued or refused.
     *
     * @param value the hook
     * @return this builder
     */
    public Builder<TClient, TUser> onExchange(ExchangeAudit<TClient, TUser> value) {
      this.onExchange = Objects.requireNonNull(value, "onExchange");
      return this;
    }

    /**
     * Sets the keys for verifying every signed subject token, even when the store returns claims.
     * An invalid signature or expired subject is {@code invalid_request}. Without keys, a signed
     * subject token is refused with {@code server_error}.
     *
     * @param value the signing keys
     * @return this builder
     */
    public Builder<TClient, TUser> signingKeys(SigningKeyProvider value) {
      this.signingKeys = Objects.requireNonNull(value, "signingKeys");
      return this;
    }

    /**
     * Builds the grant.
     *
     * @return the grant
     */
    public TokenExchangeGrant<TClient, TUser> build() {
      return new TokenExchangeGrant<>(this);
    }
  }
}
