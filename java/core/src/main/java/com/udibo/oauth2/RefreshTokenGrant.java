package com.udibo.oauth2;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The refresh token grant (RFC 6749 §6) with rotation and reuse detection. Each refresh rotates the
 * presented token out of its family; presenting a rotated-out member again, by its own client and
 * outside the replay grace, revokes the whole family and reports a {@link TokenReuseEvent}.
 *
 * {@snippet class="com.udibo.oauth2.snippets.GrantSnippets" region="refresh"}
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public final class RefreshTokenGrant<TClient extends Client, TUser extends User>
    implements Grant<TClient, TUser, RefreshTokenGrantServices<TClient, TUser>> {
  /** The grant type. */
  public static final String GRANT_TYPE = "refresh_token";

  private static final Duration REPLAY_GRACE_CLOCK_TOLERANCE = Duration.ofMinutes(5);
  private static final System.Logger LOG = System.getLogger("com.udibo.oauth2");

  private final GrantSettings settings;
  private final @Nullable TokenReuseHook<TClient, TUser> onTokenReuse;
  private final Duration replayGrace;
  private final boolean resourceIndicators;

  private RefreshTokenGrant(Builder<TClient, TUser> b) {
    this.settings = new GrantSettings(true, b.clock);
    this.onTokenReuse = b.onTokenReuse;
    this.replayGrace = b.replayGrace;
    this.resourceIndicators = b.resourceIndicators;
  }

  /**
   * A builder with the defaults: the system clock, no replay grace, no reuse hook and resource
   * indicators off.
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

  @Override
  public Class<?> servicesType() {
    return RefreshTokenGrantServices.class;
  }

  @Override
  public boolean issuesIdToken() {
    return true;
  }

  @Override
  public List<String> singletonParameters() {
    return List.of("refresh_token", "scope");
  }

  /**
   * The settings; refresh tokens are always issued.
   *
   * @return the settings
   */
  public GrantSettings settings() {
    return settings;
  }

  @Override
  public AuthenticatedClient<TClient> authenticateClient(
      TokenRequest request, RefreshTokenGrantServices<TClient, TUser> services)
      throws InterruptedException {
    return ClientAuthentication.authenticateRequest(
        request.request(), request.body(), services.clientService());
  }

  @Override
  public IssuedToken<TClient, TUser> token(
      TokenRequest request,
      RefreshTokenGrantServices<TClient, TUser> services,
      AuthenticatedClient<TClient> authenticated,
      TokenRequestBinding binding)
      throws Exception {
    RefreshTokenStore<TClient, TUser> tokenService = services.tokenService();
    TClient client = authenticated.client();
    Form body = request.body();
    String presented = body.first("refresh_token");
    if (presented == null) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.INVALID_REQUEST, "refresh_token parameter required");
    }
    if (Secret.isPlaceholder(presented)) {
      throw invalidGrant("invalid refresh_token");
    }
    RefreshToken<TClient, TUser> current = tokenService.getRefreshToken(presented);
    if (current == null) {
      detectReuse(tokenService, presented, client);
      throw invalidGrant("invalid refresh_token");
    }
    Instant now = settings.clock().instant();
    if (Expiry.isStoredExpired(current.refreshTokenExpiresAt(), now, Duration.ZERO)) {
      throw invalidGrant("invalid refresh_token");
    }
    Token<TClient, TUser> currentToken = current.token();
    TUser user = currentToken.user();
    Scope scope = current.refreshScope() != null ? current.refreshScope() : currentToken.scope();
    if (!client.id().equals(currentToken.client().id())) {
      throw invalidGrant("refresh_token was issued to another client");
    }
    TokenConfirmation bound = currentToken.confirmation();
    TokenConfirmation proof = binding.confirmation();
    if (bound != null
        && !authenticated.method().authenticated()
        && (proof == null || !proof.jkt().equals(bound.jkt()))) {
      throw invalidGrant("refresh_token is bound to another DPoP key");
    }

    String resource = resourceIndicators ? currentToken.resource() : null;
    if (resourceIndicators) {
      String requested = Grants.resourceIndicatorOf(body);
      if (requested != null && !requested.equals(resource)) {
        throw OAuth2Exception.of(ErrorCode.Standard.INVALID_TARGET, "invalid resource");
      }
    } else if (currentToken.resource() != null) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.INVALID_TARGET, "resource-bound refresh is not supported");
    }

    // RFC 6749 §6: a requested scope may only narrow, never exceed, the original grant.
    Scope nextScope = scope;
    Scope requestedScope = Grants.parseScope(body.first("scope"));
    if (requestedScope != null) {
      if (scope == null || !scope.containsAll(requestedScope)) {
        throw OAuth2Exception.of(
            ErrorCode.Standard.INVALID_SCOPE,
            "requested scope exceeds the scope of the original grant");
      }
      nextScope = requestedScope;
    }

    Scope accepted = Grants.acceptScope(client, user, nextScope, services.tokenPolicy());
    if (accepted != null && (nextScope == null || !nextScope.containsAll(accepted))) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_SCOPE, "policy exceeds requested scope");
    }
    Instant familyCreatedAt = current.familyCreatedAt();
    Instant familyExpiresAt =
        familyCreatedAt == null
            ? null
            : services
                .tokenPolicy()
                .refreshTokenFamilyExpiresAt(client, user, familyCreatedAt, scope);
    if (Expiry.isStoredExpired(familyExpiresAt, now, Duration.ZERO)) {
      throw invalidGrant("refresh_token family expired");
    }

    IssuedToken<TClient, TUser> generated =
        Grants.generateForGrant(
            settings,
            services.tokenPolicy(),
            services.tokenGenerator(),
            GenerateTokenRequest.<TClient, TUser>builder(client)
                .user(user)
                .scope(accepted)
                .authenticationContext(currentToken.authenticationContext())
                .familyExpiresAt(familyExpiresAt)
                .resource(resource)
                .extensions(binding.extensions())
                .build(),
            scope);
    RefreshToken<TClient, TUser> next =
        switch (generated) {
          case IssuedToken.WithRefresh<TClient, TUser> w -> w.refresh();
          case IssuedToken.Access<TClient, TUser> a ->
              RefreshToken.of(a.token(), current.refreshToken())
                  .withRefreshTokenExpiresAt(current.refreshTokenExpiresAt());
        };
    // A rotation stays in its ancestor's family, so replaying any rotated-out member revokes the
    // whole chain.
    next =
        next.withRefreshScope(Objects.equals(scope, accepted) ? null : scope)
            .withFamily(
                current.familyId() != null ? current.familyId() : next.familyId(),
                familyCreatedAt != null ? familyCreatedAt : next.familyCreatedAt());
    IssuedToken<TClient, TUser> capped = new IssuedToken.WithRefresh<>(next);
    if (familyExpiresAt != null) {
      capped = Grants.capAtFamilyExpiry(capped, familyExpiresAt);
    }
    RefreshToken<TClient, TUser> toRotate =
        ((IssuedToken.WithRefresh<TClient, TUser>) capped).refresh();
    request.prepare(toRotate.token());
    RefreshToken<TClient, TUser> rotated = tokenService.rotate(current, toRotate);
    if (rotated == null) {
      throw invalidGrant("refresh_token was already consumed");
    }
    if (!Objects.equals(rotated.token().scope(), accepted)
        || (rotated.refreshScope() != null
            && (scope == null || !scope.containsAll(rotated.refreshScope())))) {
      if (toRotate.familyId() != null) {
        tokenService.revokeFamily(toRotate.familyId());
      }
      throw OAuth2Exception.of(ErrorCode.Standard.SERVER_ERROR, "rotation changed approved scope");
    }
    IssuedToken<TClient, TUser> issued = new IssuedToken.WithRefresh<>(rotated);
    if (resourceIndicators) {
      Grants.assertStoredResource(tokenService, issued, resource);
    }
    return issued;
  }

  private void detectReuse(
      RefreshTokenStore<TClient, TUser> tokenService, String presented, TClient client)
      throws Exception {
    // An unknown but previously rotated token means an old member of a rotation family was
    // replayed (stolen or raced): revoke the entire family so neither party keeps a live session.
    RefreshToken<TClient, TUser> replayed = tokenService.getRevokedRefreshToken(presented);
    if (replayed == null) {
      return;
    }
    String familyId = replayed.familyId();
    if (familyId == null
        || !replayed.token().client().id().equals(client.id())
        || withinReplayGrace(tokenService, replayed, familyId)) {
      return;
    }
    boolean familyRevoked = tokenService.revokeFamily(familyId);
    notifyTokenReuse(
        new TokenReuseEvent<>(
            familyId, replayed.token().client(), replayed.token().user(), familyRevoked));
  }

  private boolean withinReplayGrace(
      RefreshTokenStore<TClient, TUser> tokenService,
      RefreshToken<TClient, TUser> replayed,
      String familyId)
      throws Exception {
    Instant rotatedAt = replayed.rotatedAt();
    if (replayGrace.isZero() || rotatedAt == null) {
      return false;
    }
    Duration elapsed = Duration.between(rotatedAt, settings.clock().instant());
    boolean withinTolerance =
        elapsed.compareTo(REPLAY_GRACE_CLOCK_TOLERANCE.negated()) >= 0
            && elapsed.compareTo(replayGrace.plus(REPLAY_GRACE_CLOCK_TOLERANCE)) <= 0;
    if (!withinTolerance || !tokenService.isWithinReplayGrace(replayed, replayGrace)) {
      return false;
    }
    return tokenService.hasLiveRefreshToken(familyId);
  }

  private void notifyTokenReuse(TokenReuseEvent<TClient, TUser> event) {
    TokenReuseHook<TClient, TUser> hook = onTokenReuse;
    if (hook == null) {
      return;
    }
    try {
      hook.onTokenReuse(event);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    } catch (Exception e) {
      // The family is already revoked; a failing hook must not change the answer.
      LOG.log(
          System.Logger.Level.WARNING,
          "[udibo-oauth2] onTokenReuse hook failed: " + e.getClass().getName());
    }
  }

  private static OAuth2Exception invalidGrant(String description) {
    return OAuth2Exception.of(ErrorCode.Standard.INVALID_GRANT, description);
  }

  /**
   * Reports detected refresh token reuse.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  @FunctionalInterface
  public interface TokenReuseHook<TClient extends Client, TUser extends User> {
    /**
     * Called after the replayed token's family is revoked.
     *
     * @param event what was replayed
     * @throws Exception when the hook fails; it is logged and the answer does not change
     */
    void onTokenReuse(TokenReuseEvent<TClient, TUser> event) throws Exception;
  }

  /**
   * Builds a {@link RefreshTokenGrant}.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public static final class Builder<TClient extends Client, TUser extends User> {
    private Clock clock = Clock.systemUTC();
    private @Nullable TokenReuseHook<TClient, TUser> onTokenReuse;
    private Duration replayGrace = Duration.ZERO;
    private boolean resourceIndicators;

    private Builder() {}

    /**
     * Sets the clock.
     *
     * @param value the clock
     * @return this builder
     */
    public Builder<TClient, TUser> clock(Clock value) {
      this.clock = Objects.requireNonNull(value, "clock");
      return this;
    }

    /**
     * Reports detected refresh token reuse, after the family is revoked. A hook that throws is
     * logged and does not change the answer.
     *
     * @param value the hook, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> onTokenReuse(@Nullable TokenReuseHook<TClient, TUser> value) {
      this.onTokenReuse = value;
      return this;
    }

    /**
     * How long after a rotation its rotated-out token may be presented again without revoking the
     * family, while the family still has a live member: a client that lost the rotation's response
     * retries safely. Zero (the default) turns it off.
     *
     * @param value a non-negative duration
     * @return this builder
     */
    public Builder<TClient, TUser> replayGrace(Duration value) {
      Objects.requireNonNull(value, "replayGrace");
      if (value.isNegative()) {
        throw new IllegalArgumentException("replayGrace must not be negative");
      }
      this.replayGrace = value;
      return this;
    }

    /**
     * Carries the presented token's RFC 8707 resource to its successor, and refuses a request
     * naming a different one. When off, a resource-bound refresh token is refused.
     *
     * @param value whether to enable resource indicators
     * @return this builder
     */
    public Builder<TClient, TUser> resourceIndicators(boolean value) {
      this.resourceIndicators = value;
      return this;
    }

    /**
     * Builds the grant.
     *
     * @return the grant
     */
    public RefreshTokenGrant<TClient, TUser> build() {
      return new RefreshTokenGrant<>(this);
    }
  }
}
