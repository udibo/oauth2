package com.udibo.oauth2;

import com.udibo.oauth2.crypto.Crypto;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The authorization code grant (RFC 6749 §4.1) with PKCE (RFC 7636). The authorization endpoint
 * issues codes with {@link #generateAuthorizationCode}; the token endpoint exchanges them through
 * {@link #token}, which claims the code and saves its token in one store call. A spent code
 * presented again revokes the tokens issued from it and reports a {@link CodeReuseEvent}.
 *
 * {@snippet class="com.udibo.oauth2.snippets.GrantSnippets" region="authorization-code"}
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public final class AuthorizationCodeGrant<TClient extends Client, TUser extends User>
    implements Grant<TClient, TUser, AuthorizationCodeGrantServices<TClient, TUser>> {
  /** The grant type. */
  public static final String GRANT_TYPE = "authorization_code";

  private static final System.Logger LOG = System.getLogger("com.udibo.oauth2");
  private static final Scope OFFLINE_ACCESS = Scope.of("offline_access");

  private final GrantSettings settings;
  private final Map<String, Pkce.ChallengeMethod> challengeMethods;
  private final boolean requirePkce;
  private final boolean requireClientAuthentication;
  private final @Nullable ResourcePolicy<TClient, TUser> resourcePolicy;
  private final @Nullable CodeReuseHook<TClient> onCodeReuse;

  private AuthorizationCodeGrant(Builder<TClient, TUser> b) {
    this.settings = new GrantSettings(b.allowRefreshToken, b.clock);
    this.challengeMethods = Map.copyOf(b.challengeMethods);
    this.requirePkce = b.requirePkce;
    this.requireClientAuthentication = b.requireClientAuthentication;
    this.resourcePolicy = b.resourceIndicators;
    this.onCodeReuse = b.onCodeReuse;
  }

  /**
   * A builder with the defaults: refresh tokens on, {@code S256} only, PKCE and client
   * authentication required, no resource indicators and the system clock.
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
    return AuthorizationCodeGrantServices.class;
  }

  @Override
  public boolean issuesIdToken() {
    return true;
  }

  @Override
  public List<String> singletonParameters() {
    return List.of("code", "redirect_uri", "code_verifier");
  }

  /**
   * The settings.
   *
   * @return the settings
   */
  public GrantSettings settings() {
    return settings;
  }

  /**
   * Whether a code request must carry a PKCE challenge.
   *
   * @return whether PKCE is required
   */
  public boolean requirePkce() {
    return requirePkce;
  }

  /**
   * The resource policy, when resource indicators are enabled.
   *
   * @return the policy, or {@code null}
   */
  public @Nullable ResourcePolicy<TClient, TUser> resourcePolicy() {
    return resourcePolicy;
  }

  /**
   * The PKCE challenge method names this grant accepts, sorted, as the metadata advertises them in
   * {@code code_challenge_methods_supported}.
   *
   * @return the method names
   */
  public List<String> challengeMethods() {
    return challengeMethods.keySet().stream().sorted().toList();
  }

  /**
   * Whether {@code challengeMethod} is one this grant accepts ({@code null} means {@code S256}).
   *
   * @param challengeMethod the method name, or {@code null}
   * @return whether it is accepted
   */
  public boolean validateChallengeMethod(@Nullable String challengeMethod) {
    return Pkce.challengeMethod(challengeMethods, challengeMethod) != null;
  }

  /**
   * Looks up a client by id, for the authorization endpoint.
   *
   * @param clientId the client id
   * @param clientService the client service
   * @return the client
   * @throws OAuth2Exception {@code invalid_client} when there is none or the service refuses
   * @throws InterruptedException when the thread is interrupted
   */
  public TClient getClient(String clientId, ClientService<TClient, TUser> clientService)
      throws InterruptedException {
    FixedAnswer.Answer<TClient> found = FixedAnswer.run(() -> clientService.get(clientId));
    TClient client = found == null ? null : found.value();
    if (client == null) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_CLIENT, "client not found");
    }
    return client;
  }

  /**
   * Authenticates the client. When client authentication is not required, a request carrying a
   * {@code code_verifier} identifies its client by id alone, and the method is {@code none}.
   */
  @Override
  public AuthenticatedClient<TClient> authenticateClient(
      TokenRequest request, AuthorizationCodeGrantServices<TClient, TUser> services)
      throws InterruptedException {
    PresentedClientCredentials credentials =
        ClientAuthentication.extract(request.request(), request.body());
    String codeVerifier = request.body().first("code_verifier");
    if (codeVerifier != null && !codeVerifier.isEmpty() && !requireClientAuthentication) {
      FixedAnswer.Answer<TClient> found =
          FixedAnswer.run(() -> services.clientService().get(credentials.clientId()));
      TClient client = found == null ? null : found.value();
      if (client == null) {
        throw OAuth2Exception.of(ErrorCode.Standard.INVALID_CLIENT, "client authentication failed");
      }
      return new AuthenticatedClient<>(client, ClientAuthenticationMethod.NONE);
    }
    return ClientAuthentication.authenticate(credentials, services.clientService());
  }

  void validateCodeRequest(
      ClientService<TClient, TUser> clients,
      String clientId,
      @Nullable Scope scope,
      @Nullable String challenge,
      @Nullable String method,
      @Nullable String nonce)
      throws InterruptedException {
    if (challenge != null && !challenge.isEmpty()) {
      if (!validateChallengeMethod(method)) {
        throw invalidRequest("unsupported code_challenge_method");
      }
      if (!Pkce.isValidCodeChallenge(challenge, method)) {
        throw invalidRequest(
            "code_challenge must be 43-128 characters using [A-Z] / [a-z] / [0-9] / - / . / _ / ~");
      }
      return;
    }
    if (requirePkce) {
      throw invalidRequest("code_challenge required (PKCE is required for this grant)");
    }
    if (method != null && !method.isEmpty()) {
      throw invalidRequest("code_challenge required when code_challenge_method is set");
    }
    if (nonce == null || nonce.isEmpty() || scope == null || !scope.contains("openid")) {
      throw invalidRequest("PKCE or a confidential OpenID Connect request required");
    }
    FixedAnswer.Answer<TClient> registered = FixedAnswer.run(() -> clients.get(clientId));
    TClient client = registered == null ? null : registered.value();
    if (client == null || !clientId.equals(client.id())) {
      throw invalidRequest("registered client required without PKCE");
    }
    FixedAnswer.Answer<TClient> publicClient =
        FixedAnswer.run(() -> clients.getAuthenticated(clientId, null));
    if (publicClient == null || publicClient.value() != null) {
      throw invalidRequest("public clients require PKCE");
    }
  }

  /**
   * Issues and saves an authorization code. An actor's code never carries {@code offline_access}. A
   * code bound to a resource, an actor or a DPoP key is read back, and refused with {@code
   * server_error} when the store dropped either.
   *
   * @param request what to issue
   * @param services the services
   * @return the saved code
   * @throws OAuth2Exception {@code invalid_request} for invalid PKCE or a missing binding, {@code
   *     server_error} when a resource is given without resource indicators, or the store does not
   *     keep the resource, actor or DPoP key
   * @throws Exception when a service fails
   */
  public AuthorizationCode<TClient, TUser> generateAuthorizationCode(
      GenerateAuthorizationCodeRequest<TClient, TUser> request,
      AuthorizationCodeGrantServices<TClient, TUser> services)
      throws Exception {
    AuthorizationCodeService<TClient, TUser> codes = services.authorizationCodeService();
    TClient client = request.client();
    TUser user = request.user();
    String jkt = request.dpopJkt();
    String resource = request.resource();
    if (resource != null && resourcePolicy == null) {
      throw serverError("resource requires resourceIndicators");
    }
    ActorClaim actor = request.actor();
    Scope scope = request.scope();
    if (actor != null && scope != null && scope.contains("offline_access")) {
      scope = scope.difference(OFFLINE_ACCESS);
    }
    String redirectUri = request.redirectUri();
    String challenge = request.challenge();
    String challengeMethod = request.challengeMethod();
    String nonce = request.nonce();
    validateCodeRequest(
        services.clientService(), client.id(), scope, challenge, challengeMethod, nonce);
    AuthorizationCode<TClient, TUser> code =
        AuthorizationCode.builder(
                Secret.of(codes.generateCode(client, user, scope)),
                codes.expiresAt(client, user, scope),
                client,
                user)
            .scope(scope)
            .redirectUri(redirectUri == null || redirectUri.isEmpty() ? null : redirectUri)
            .challenge(challenge == null || challenge.isEmpty() ? null : challenge)
            .challengeMethod(
                challengeMethod == null || challengeMethod.isEmpty() ? null : challengeMethod)
            .nonce(nonce == null || nonce.isEmpty() ? null : nonce)
            .authenticationContext(request.authenticationContext())
            .resource(resource)
            .dpopJkt(jkt)
            .actor(actor)
            .build();
    AuthorizationCode<TClient, TUser> saved = codes.save(code);
    AuthorizationCode<TClient, TUser> readBack =
        jkt != null || resource != null || actor != null ? codes.get(code.code().expose()) : null;
    if (jkt != null
        && (!jkt.equals(saved.dpopJkt()) || readBack == null || !jkt.equals(readBack.dpopJkt()))) {
      revokeQuietly(codes, code, "dpop_jkt");
      throw serverError("authorization code storage did not preserve dpop_jkt");
    }
    if (actor != null
        && (!actor.equals(saved.actor()) || readBack == null || !actor.equals(readBack.actor()))) {
      revokeQuietly(codes, code, "actor");
      throw serverError("authorization code storage did not preserve actor");
    }
    if (resource != null
        && (!resource.equals(saved.resource())
            || readBack == null
            || !resource.equals(readBack.resource()))) {
      revokeQuietly(codes, code, "resource");
      throw serverError("authorization code storage did not preserve resource");
    }
    return saved;
  }

  @Override
  public IssuedToken<TClient, TUser> token(
      TokenRequest request,
      AuthorizationCodeGrantServices<TClient, TUser> services,
      AuthenticatedClient<TClient> authenticated,
      TokenRequestBinding binding)
      throws Exception {
    AuthorizationCodeService<TClient, TUser> codes = services.authorizationCodeService();
    AuthorizationCodeTokenStore<TClient, TUser> tokenService = services.tokenService();
    TClient client = authenticated.client();
    Form body = request.body();
    String code = body.first("code");
    if (code == null) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_REQUEST, "code parameter required");
    }
    if (Secret.isPlaceholder(code)) {
      throw invalidGrant("invalid code");
    }
    CodeReplay<TClient> replay = new CodeReplay<>(code, authenticated, body.first("code_verifier"));
    AuthorizationCode<TClient, TUser> authorizationCode = codes.get(code);
    if (authorizationCode == null) {
      throw refuseClaimedCode(tokenService, replay, "invalid code");
    }
    if (Expiry.isStoredExpired(
        authorizationCode.expiresAt(), settings.clock().instant(), Duration.ZERO)) {
      throw invalidGrant("invalid code");
    }
    String resource = authorizationCode.resource();
    IssuedToken<TClient, TUser> token;
    try {
      checkExchange(authorizationCode, authenticated, body);
      String expectedJkt = authorizationCode.dpopJkt();
      TokenConfirmation confirmation = binding.confirmation();
      if (expectedJkt != null
          && (confirmation == null || !expectedJkt.equals(confirmation.jkt()))) {
        throw invalidGrant("authorization code requires a matching DPoP proof");
      }
      ActorClaim actor = authorizationCode.actor();
      AccessTokenExtensions extensions = binding.extensions();
      if (actor != null) {
        extensions = new AccessTokenExtensions(actor, extensions.confirmation());
      }
      token =
          Grants.generateToken(
              settings,
              services.tokenPolicy(),
              services.tokenGenerator(),
              GenerateTokenRequest.<TClient, TUser>builder(client)
                  .user(authorizationCode.user())
                  .scope(authorizationCode.scope())
                  .authenticationContext(authorizationCode.authenticationContext())
                  .resource(resource)
                  .extensions(extensions)
                  .build());
    } catch (Exception e) {
      consumeFailedExchange(codes, tokenService, replay);
      throw e;
    }
    String verifier = replay.codeVerifier();
    token =
        withAccess(
            token,
            token.token().toBuilder()
                .code(Secret.of(code))
                .codeVerifierHash(verifier == null ? null : Crypto.sha256Hex(verifier))
                .build());
    String nonce = authorizationCode.nonce();
    request.prepare(nonce == null ? token.token() : token.token().toBuilder().nonce(nonce).build());
    IssuedToken<TClient, TUser> toSave = token;
    CodeExchangeOutcome<TClient, TUser> exchange =
        Grants.settleCodeExchange(() -> tokenService.exchangeCode(code, authorizationCode, toSave));
    IssuedToken<TClient, TUser> saved =
        switch (exchange) {
          case CodeExchangeOutcome.Claimed<TClient, TUser> c ->
              throw refuseClaimedCode(tokenService, replay, null);
          case CodeExchangeOutcome.Refused<TClient, TUser> r -> {
            consumeFailedExchange(codes, tokenService, replay);
            throw r.error();
          }
          case CodeExchangeOutcome.Exchanged<TClient, TUser> e -> e.token();
        };
    if (resource != null || resourcePolicy != null) {
      Grants.assertStoredResource(tokenService, saved, resource);
    }
    ActorClaim actor = authorizationCode.actor();
    if (actor != null) {
      assertStoredActor(tokenService, saved.token(), actor);
    }
    return nonce == null
        ? saved
        : withAccess(saved, saved.token().toBuilder().nonce(nonce).build());
  }

  private void checkExchange(
      AuthorizationCode<TClient, TUser> code,
      AuthenticatedClient<TClient> authenticated,
      Form body) {
    String codeVerifier = body.first("code_verifier");
    if (codeVerifier != null) {
      if (!Pkce.isValidCodeVerifier(codeVerifier)) {
        throw OAuth2Exception.of(
            ErrorCode.Standard.INVALID_REQUEST,
            "code_verifier must be 43-128 characters using [A-Z] / [a-z] / [0-9] / - / . / _ / ~");
      }
      if (!verifyCode(code, codeVerifier)) {
        throw invalidGrant("code_verifier verification failed");
      }
    } else if (code.challenge() != null) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_REQUEST, "code_verifier required");
    } else if (requirePkce) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.INVALID_REQUEST, "PKCE is required for this grant");
    } else if (authenticated.method() == ClientAuthenticationMethod.NONE
        || code.nonce() == null
        || code.nonce().isEmpty()
        || code.scope() == null
        || !code.scope().contains("openid")) {
      throw invalidGrant("invalid OpenID Connect binding");
    }
    if (!authenticated.client().id().equals(code.client().id())) {
      throw invalidGrant("code was issued to another client");
    }
    String redirectUri = body.first("redirect_uri");
    String expected = code.redirectUri();
    if (expected != null) {
      if (redirectUri == null) {
        throw invalidGrant("redirect_uri parameter required");
      }
      if (!redirectUri.equals(expected)) {
        throw invalidGrant("incorrect redirect_uri");
      }
    } else if (redirectUri != null && !redirectUri.isEmpty()) {
      throw invalidGrant("did not expect redirect_uri parameter");
    }
    if (resourcePolicy != null) {
      String requested = Grants.resourceIndicatorOf(body);
      if (requested != null && !requested.equals(code.resource())) {
        throw OAuth2Exception.of(ErrorCode.Standard.INVALID_TARGET, "invalid resource");
      }
    }
  }

  private boolean verifyCode(AuthorizationCode<TClient, TUser> code, String verifier) {
    String challenge = code.challenge();
    if (challenge == null) {
      return false;
    }
    Pkce.ChallengeMethod method = Pkce.challengeMethod(challengeMethods, code.challengeMethod());
    if (method == null) {
      throw serverError("code_challenge_method not implemented");
    }
    return MessageDigest.isEqual(
        method.challenge(verifier).getBytes(StandardCharsets.UTF_8),
        challenge.getBytes(StandardCharsets.UTF_8));
  }

  /** What a refusal needs to revoke a replayed code's tokens. */
  private record CodeReplay<TClient extends Client>(
      String code, AuthenticatedClient<TClient> client, @Nullable String codeVerifier) {}

  private void consumeFailedExchange(
      AuthorizationCodeService<TClient, TUser> codes,
      AuthorizationCodeTokenStore<TClient, TUser> tokenService,
      CodeReplay<TClient> replay) {
    try {
      if (!codes.revoke(replay.code())) {
        refuseClaimedCode(tokenService, replay, null);
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    } catch (Exception e) {
      LOG.log(
          System.Logger.Level.WARNING,
          "[udibo-oauth2] could not consume the code of a failed exchange: "
              + e.getClass().getName());
    }
  }

  private OAuth2Exception refuseClaimedCode(
      AuthorizationCodeTokenStore<TClient, TUser> tokenService,
      CodeReplay<TClient> replay,
      @Nullable String unrevokedMessage)
      throws Exception {
    TClient client = replay.client().client();
    boolean revoked = false;
    String verifier = replay.codeVerifier();
    if (replay.client().method().authenticated()) {
      revoked = tokenService.revokeCode(replay.code(), client, null);
    } else if (verifier != null) {
      revoked = tokenService.revokeCode(replay.code(), client, Crypto.sha256Hex(verifier));
    }
    if (!revoked) {
      return invalidGrant(unrevokedMessage == null ? "code already used" : unrevokedMessage);
    }
    notifyCodeReuse(new CodeReuseEvent<>(Crypto.sha256Hex(replay.code()), client));
    return invalidGrant("code already used");
  }

  private void notifyCodeReuse(CodeReuseEvent<TClient> event) {
    CodeReuseHook<TClient> hook = onCodeReuse;
    if (hook == null) {
      return;
    }
    try {
      hook.onCodeReuse(event);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    } catch (Exception e) {
      LOG.log(
          System.Logger.Level.WARNING,
          "[udibo-oauth2] onCodeReuse hook failed: " + e.getClass().getName());
    }
  }

  private static <TClient extends Client, TUser extends User> void assertStoredActor(
      AuthorizationCodeTokenStore<TClient, TUser> tokenService,
      Token<TClient, TUser> saved,
      ActorClaim actor)
      throws Exception {
    if (actor.equals(saved.actor())) {
      Token<TClient, TUser> readBack = tokenService.getToken(saved.accessToken().expose());
      if (readBack == null) {
        throw invalidGrant("grant was revoked");
      }
      if (actor.equals(readBack.actor())) {
        return;
      }
    }
    try {
      tokenService.revoke(saved.accessToken().expose(), TokenTypeHint.ACCESS_TOKEN);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    } catch (Exception e) {
      // The refusal below is the answer; a failed cleanup must not replace it.
    }
    throw serverError("token storage did not preserve actor");
  }

  private static <TClient extends Client, TUser extends User> void revokeQuietly(
      AuthorizationCodeService<TClient, TUser> codes,
      AuthorizationCode<TClient, TUser> code,
      String dropped) {
    try {
      codes.revoke(code.code().expose());
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    } catch (Exception e) {
      LOG.log(
          System.Logger.Level.WARNING,
          "[udibo-oauth2] could not revoke a code whose store dropped its " + dropped);
    }
  }

  private static <TClient extends Client, TUser extends User>
      IssuedToken<TClient, TUser> withAccess(
          IssuedToken<TClient, TUser> token, Token<TClient, TUser> access) {
    return switch (token) {
      case IssuedToken.Access<TClient, TUser> a -> new IssuedToken.Access<>(access);
      case IssuedToken.WithRefresh<TClient, TUser> w ->
          new IssuedToken.WithRefresh<>(w.refresh().withToken(access));
    };
  }

  private static OAuth2Exception invalidRequest(String description) {
    return OAuth2Exception.of(ErrorCode.Standard.INVALID_REQUEST, description);
  }

  private static OAuth2Exception invalidGrant(String description) {
    return OAuth2Exception.of(ErrorCode.Standard.INVALID_GRANT, description);
  }

  private static OAuth2Exception serverError(String description) {
    return OAuth2Exception.of(ErrorCode.Standard.SERVER_ERROR, description);
  }

  /**
   * Reports a replayed authorization code.
   *
   * @param <TClient> the application's client type
   */
  @FunctionalInterface
  public interface CodeReuseHook<TClient extends Client> {
    /**
     * Called after the tokens issued from the code are revoked.
     *
     * @param event what was replayed
     * @throws Exception when the hook fails; it is logged and the answer does not change
     */
    void onCodeReuse(CodeReuseEvent<TClient> event) throws Exception;
  }

  /**
   * Builds an {@link AuthorizationCodeGrant}.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public static final class Builder<TClient extends Client, TUser extends User> {
    private boolean allowRefreshToken = true;
    private Clock clock = Clock.systemUTC();
    private Map<String, Pkce.ChallengeMethod> challengeMethods = Pkce.CHALLENGE_METHODS;
    private boolean requirePkce = true;
    private boolean requireClientAuthentication = true;
    private @Nullable ResourcePolicy<TClient, TUser> resourceIndicators;
    private @Nullable CodeReuseHook<TClient> onCodeReuse;

    private Builder() {}

    /**
     * Whether to issue refresh tokens. {@code true} by default.
     *
     * @param value whether to issue them
     * @return this builder
     */
    public Builder<TClient, TUser> allowRefreshToken(boolean value) {
      this.allowRefreshToken = value;
      return this;
    }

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
     * Sets the accepted PKCE methods by name. {@link Pkce#CHALLENGE_METHODS} ({@code S256}) by
     * default.
     *
     * @param value the methods
     * @return this builder
     */
    public Builder<TClient, TUser> challengeMethods(Map<String, Pkce.ChallengeMethod> value) {
      this.challengeMethods = Map.copyOf(value);
      return this;
    }

    /**
     * Whether every code request must carry a PKCE challenge. {@code true} by default. When false,
     * only confidential OpenID Connect clients may use a nonce instead. They must verify it in the
     * signed ID token before using any token.
     *
     * @param value whether PKCE is required
     * @return this builder
     */
    public Builder<TClient, TUser> requirePkce(boolean value) {
      this.requirePkce = value;
      return this;
    }

    /**
     * Whether a request with a {@code code_verifier} must still authenticate its client. {@code
     * true} by default; {@code false} lets a public client exchange with PKCE alone.
     *
     * @param value whether client authentication is required
     * @return this builder
     */
    public Builder<TClient, TUser> requireClientAuthentication(boolean value) {
      this.requireClientAuthentication = value;
      return this;
    }

    /**
     * Enables RFC 8707 resource indicators, decided by {@code value} at the authorization endpoint.
     *
     * @param value the policy, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> resourceIndicators(
        @Nullable ResourcePolicy<TClient, TUser> value) {
      this.resourceIndicators = value;
      return this;
    }

    /**
     * Reports replayed codes, after their tokens are revoked.
     *
     * @param value the hook, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> onCodeReuse(@Nullable CodeReuseHook<TClient> value) {
      this.onCodeReuse = value;
      return this;
    }

    /**
     * Builds the grant.
     *
     * @return the grant
     */
    public AuthorizationCodeGrant<TClient, TUser> build() {
      return new AuthorizationCodeGrant<>(this);
    }
  }
}
