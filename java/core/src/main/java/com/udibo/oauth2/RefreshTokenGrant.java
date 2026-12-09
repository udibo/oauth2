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
 * {@snippet :
 * RefreshTokenGrant<App, Person> grant =
 *     RefreshTokenGrant.<App, Person>builder().replayGrace(Duration.ofSeconds(10)).build();
 * }
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public final class RefreshTokenGrant<C extends Client, U extends User>
    implements Grant<C, U, RefreshTokenGrantServices<C, U>> {
  /** The grant type. */
  public static final String GRANT_TYPE = "refresh_token";

  private static final Duration REPLAY_GRACE_CLOCK_TOLERANCE = Duration.ofMinutes(5);
  private static final System.Logger LOG = System.getLogger("com.udibo.oauth2");

  private final GrantSettings settings;
  private final @Nullable TokenReuseHook<C, U> onTokenReuse;
  private final Duration replayGrace;
  private final boolean resourceIndicators;

  private RefreshTokenGrant(Builder<C, U> b) {
    this.settings = new GrantSettings(true, b.clock);
    this.onTokenReuse = b.onTokenReuse;
    this.replayGrace = b.replayGrace;
    this.resourceIndicators = b.resourceIndicators;
  }

  /**
   * A builder with the defaults: the system clock, no replay grace, no reuse hook and resource
   * indicators off.
   *
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the builder
   */
  public static <C extends Client, U extends User> Builder<C, U> builder() {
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
  public AuthenticatedClient<C> authenticateClient(
      TokenRequest request, RefreshTokenGrantServices<C, U> services) throws InterruptedException {
    return ClientAuthentication.authenticateRequest(
        request.request(), request.body(), services.clientService());
  }

  @Override
  public IssuedToken<C, U> token(
      TokenRequest request,
      RefreshTokenGrantServices<C, U> services,
      AuthenticatedClient<C> authenticated,
      TokenRequestBinding binding)
      throws Exception {
    RefreshTokenStore<C, U> tokenService = services.tokenService();
    C client = authenticated.client();
    Form body = request.body();
    String presented = body.first("refresh_token");
    if (presented == null) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.INVALID_REQUEST, "refresh_token parameter required");
    }
    if (Secret.isPlaceholder(presented)) {
      throw invalidGrant("invalid refresh_token");
    }
    RefreshToken<C, U> current = tokenService.getRefreshToken(presented);
    if (current == null) {
      detectReuse(tokenService, presented, client);
      throw invalidGrant("invalid refresh_token");
    }
    Instant now = settings.clock().instant();
    if (Expiry.isStoredExpired(current.refreshTokenExpiresAt(), now, Duration.ZERO)) {
      throw invalidGrant("invalid refresh_token");
    }
    Token<C, U> currentToken = current.token();
    U user = currentToken.user();
    Scope scope = currentToken.scope();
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

    Instant familyCreatedAt = current.familyCreatedAt();
    Instant familyExpiresAt =
        familyCreatedAt == null
            ? null
            : services
                .tokenPolicy()
                .refreshTokenFamilyExpiresAt(client, user, familyCreatedAt, nextScope);
    if (Expiry.isStoredExpired(familyExpiresAt, now, Duration.ZERO)) {
      throw invalidGrant("refresh_token family expired");
    }

    IssuedToken<C, U> generated =
        Grants.generateToken(
            settings,
            services.tokenPolicy(),
            services.tokenGenerator(),
            GenerateTokenRequest.<C, U>builder(client)
                .user(user)
                .scope(nextScope)
                .authenticationContext(currentToken.authenticationContext())
                .familyExpiresAt(familyExpiresAt)
                .resource(resource)
                .extensions(binding.extensions())
                .build());
    RefreshToken<C, U> next =
        switch (generated) {
          case IssuedToken.WithRefresh<C, U> w -> w.refresh();
          case IssuedToken.Access<C, U> a ->
              RefreshToken.of(a.token(), current.refreshToken())
                  .withRefreshTokenExpiresAt(current.refreshTokenExpiresAt());
        };
    // A rotation stays in its ancestor's family, so replaying any rotated-out member revokes the
    // whole chain.
    next =
        next.withFamily(
            current.familyId() != null ? current.familyId() : next.familyId(),
            familyCreatedAt != null ? familyCreatedAt : next.familyCreatedAt());
    IssuedToken<C, U> capped = new IssuedToken.WithRefresh<>(next);
    if (familyExpiresAt != null) {
      capped = Grants.capAtFamilyExpiry(capped, familyExpiresAt);
    }
    RefreshToken<C, U> toRotate = ((IssuedToken.WithRefresh<C, U>) capped).refresh();
    request.prepare(toRotate.token());
    RefreshToken<C, U> rotated = tokenService.rotate(current, toRotate);
    if (rotated == null) {
      throw invalidGrant("refresh_token was already consumed");
    }
    IssuedToken<C, U> issued = new IssuedToken.WithRefresh<>(rotated);
    if (resourceIndicators) {
      Grants.assertStoredResource(tokenService, issued, resource);
    }
    return issued;
  }

  private void detectReuse(RefreshTokenStore<C, U> tokenService, String presented, C client)
      throws Exception {
    // An unknown but previously rotated token means an old member of a rotation family was
    // replayed (stolen or raced): revoke the entire family so neither party keeps a live session.
    RefreshToken<C, U> replayed = tokenService.getRevokedRefreshToken(presented);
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
      RefreshTokenStore<C, U> tokenService, RefreshToken<C, U> replayed, String familyId)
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

  private void notifyTokenReuse(TokenReuseEvent<C, U> event) {
    TokenReuseHook<C, U> hook = onTokenReuse;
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
   * @param <C> the application's client type
   * @param <U> the application's user type
   */
  @FunctionalInterface
  public interface TokenReuseHook<C extends Client, U extends User> {
    /**
     * Called after the replayed token's family is revoked.
     *
     * @param event what was replayed
     * @throws Exception when the hook fails; it is logged and the answer does not change
     */
    void onTokenReuse(TokenReuseEvent<C, U> event) throws Exception;
  }

  /**
   * Builds a {@link RefreshTokenGrant}.
   *
   * @param <C> the application's client type
   * @param <U> the application's user type
   */
  public static final class Builder<C extends Client, U extends User> {
    private Clock clock = Clock.systemUTC();
    private @Nullable TokenReuseHook<C, U> onTokenReuse;
    private Duration replayGrace = Duration.ZERO;
    private boolean resourceIndicators;

    private Builder() {}

    /**
     * Sets the clock.
     *
     * @param value the clock
     * @return this builder
     */
    public Builder<C, U> clock(Clock value) {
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
    public Builder<C, U> onTokenReuse(@Nullable TokenReuseHook<C, U> value) {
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
    public Builder<C, U> replayGrace(Duration value) {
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
    public Builder<C, U> resourceIndicators(boolean value) {
      this.resourceIndicators = value;
      return this;
    }

    /**
     * Builds the grant.
     *
     * @return the grant
     */
    public RefreshTokenGrant<C, U> build() {
      return new RefreshTokenGrant<>(this);
    }
  }
}
