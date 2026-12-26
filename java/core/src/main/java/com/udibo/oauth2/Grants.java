package com.udibo.oauth2;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import org.jspecify.annotations.Nullable;

/** The functions the built-in grants share, for building a custom {@link Grant}. */
public final class Grants {
  private Grants() {}

  /**
   * Parses a request's {@code scope} parameter.
   *
   * @param scopeText the parameter, or {@code null}
   * @return the scope, or {@code null} when the request sent none or an empty one
   * @throws OAuth2Exception {@code invalid_scope} when the text is not a valid scope
   */
  public static @Nullable Scope parseScope(@Nullable String scopeText) {
    if (scopeText == null || scopeText.isEmpty()) {
      return null;
    }
    try {
      return Scope.parse(scopeText);
    } catch (ScopeSyntaxException e) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_SCOPE, "invalid scope");
    }
  }

  /**
   * The scope to grant, per {@link TokenPolicy#acceptedScope}: the requested scope on accept, the
   * decision's scope on grant.
   *
   * @param client the client
   * @param user the resource owner, or {@code null} for client credentials
   * @param scope the requested scope, or {@code null}
   * @param tokenPolicy the policy
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the scope to grant, or {@code null}
   * @throws OAuth2Exception {@code invalid_scope} when the policy rejects it
   * @throws Exception when the policy fails
   */
  public static <TClient extends Client, TUser extends User> @Nullable Scope acceptScope(
      TClient client,
      @Nullable TUser user,
      @Nullable Scope scope,
      TokenPolicy<TClient, TUser> tokenPolicy)
      throws Exception {
    return switch (tokenPolicy.acceptedScope(client, user, scope)) {
      case ScopeDecision.Accept a -> scope;
      case ScopeDecision.Grant g -> g.scope();
      case ScopeDecision.Reject r ->
          throw OAuth2Exception.of(
              ErrorCode.Standard.INVALID_SCOPE, scope == null ? "scope required" : "invalid scope");
    };
  }

  /**
   * Clamps a token's expiries to the absolute expiry of its rotation family, so nothing derived
   * from a family outlives it. A token with no expiry of its own takes the family's.
   *
   * @param token the token
   * @param familyExpiresAt the family's ceiling
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the clamped token
   */
  public static <TClient extends Client, TUser extends User>
      IssuedToken<TClient, TUser> capAtFamilyExpiry(
          IssuedToken<TClient, TUser> token, Instant familyExpiresAt) {
    Token<TClient, TUser> access = capAccess(token.token(), familyExpiresAt);
    return switch (token) {
      case IssuedToken.Access<TClient, TUser> a -> new IssuedToken.Access<>(access);
      case IssuedToken.WithRefresh<TClient, TUser> w -> {
        Instant refreshExpiresAt = w.refresh().refreshTokenExpiresAt();
        yield new IssuedToken.WithRefresh<>(
            w.refresh()
                .withToken(access)
                .withRefreshTokenExpiresAt(earlier(refreshExpiresAt, familyExpiresAt)));
      }
    };
  }

  private static <TClient extends Client, TUser extends User> Token<TClient, TUser> capAccess(
      Token<TClient, TUser> token, Instant ceiling) {
    Instant expiresAt = token.accessTokenExpiresAt();
    Instant capped = earlier(expiresAt, ceiling);
    return capped.equals(expiresAt)
        ? token
        : token.toBuilder().accessTokenExpiresAt(capped).build();
  }

  private static Instant earlier(@Nullable Instant value, Instant ceiling) {
    return value == null || ceiling.isBefore(value) ? ceiling : value;
  }

  /**
   * Builds a token for {@code request}: expiries from the policy, strings from the generator. It
   * includes a refresh token when {@code settings.allowRefreshToken()}, the token has a user and it
   * names no actor, which starts a new rotation family: a {@code familyId} and the {@code
   * familyCreatedAt} anchor the refresh grant caps rotations against. When the policy caps
   * families, both expiries are clamped to the new family's ceiling. The token is returned unsaved.
   *
   * @param settings the grant's settings
   * @param tokenPolicy the policy
   * @param tokenGenerator the generator
   * @param request what to issue
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the unsaved token
   * @throws OAuth2Exception {@code server_error} when the user has an empty id, before anything is
   *     minted
   * @throws Exception when the policy or generator fails
   */
  public static <TClient extends Client, TUser extends User>
      IssuedToken<TClient, TUser> generateToken(
          GrantSettings settings,
          TokenPolicy<TClient, TUser> tokenPolicy,
          TokenGenerator<TClient, TUser> tokenGenerator,
          GenerateTokenRequest<TClient, TUser> request)
          throws Exception {
    return generateForGrant(settings, tokenPolicy, tokenGenerator, request, request.scope());
  }

  static <TClient extends Client, TUser extends User> IssuedToken<TClient, TUser> generateForGrant(
      GrantSettings settings,
      TokenPolicy<TClient, TUser> tokenPolicy,
      TokenGenerator<TClient, TUser> tokenGenerator,
      GenerateTokenRequest<TClient, TUser> request,
      @Nullable Scope refreshScope)
      throws Exception {
    TClient client = request.client();
    TUser user = request.user();
    Scope scope = request.scope();
    AccessTokenExtensions extensions = request.extensions();
    if (user != null && user.id().isEmpty()) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR, "the user has no id to state as its subject");
    }
    AuthenticationContext event = user == null ? null : request.authenticationContext();
    Instant accessTokenExpiresAt = tokenPolicy.accessTokenExpiresAt(client, user, scope);

    Secret refreshValue = null;
    Instant refreshTokenExpiresAt = null;
    String familyId = null;
    Instant familyCreatedAt = null;
    Instant ceiling = request.familyExpiresAt();
    if (settings.allowRefreshToken() && user != null && extensions.actor() == null) {
      familyCreatedAt = settings.clock().instant();
      refreshValue =
          tokenGenerator.generateRefreshToken(
              new RefreshTokenRequest<>(client, user, refreshScope));
      familyId = UUID.randomUUID().toString();
      refreshTokenExpiresAt = tokenPolicy.refreshTokenExpiresAt(client, user, refreshScope);
      Instant newFamilyExpiresAt =
          tokenPolicy.refreshTokenFamilyExpiresAt(client, user, familyCreatedAt, refreshScope);
      if (newFamilyExpiresAt != null) {
        ceiling =
            ceiling != null && ceiling.isBefore(newFamilyExpiresAt) ? ceiling : newFamilyExpiresAt;
      }
    }
    if (ceiling != null) {
      accessTokenExpiresAt = earlier(accessTokenExpiresAt, ceiling);
      if (refreshValue != null) {
        refreshTokenExpiresAt = earlier(refreshTokenExpiresAt, ceiling);
      }
    }
    Secret accessValue =
        tokenGenerator.generateAccessToken(
            new AccessTokenRequest<>(
                client, user, scope, event, accessTokenExpiresAt, request.resource(), extensions));
    Token<TClient, TUser> token =
        Token.<TClient, TUser>builder(accessValue, client)
            .user(user)
            .scope(scope)
            .accessTokenExpiresAt(accessTokenExpiresAt)
            .authenticationContext(event)
            .resource(request.resource())
            .actor(extensions.actor())
            .confirmation(extensions.confirmation())
            .build();
    if (refreshValue == null) {
      return new IssuedToken.Access<>(token);
    }
    return new IssuedToken.WithRefresh<>(
        RefreshToken.of(token, refreshValue)
            .withRefreshTokenExpiresAt(refreshTokenExpiresAt)
            .withFamily(familyId, familyCreatedAt));
  }

  /**
   * Saves a token from {@link #generateToken} with the store method for its kind: {@link
   * TokenStore#saveRefreshToken} when it carries a refresh token, {@link TokenStore#save}
   * otherwise.
   *
   * @param tokenService the store
   * @param token the token
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the saved token
   * @throws Exception when the store fails
   */
  public static <TClient extends Client, TUser extends User>
      IssuedToken<TClient, TUser> saveIssuedToken(
          TokenStore<TClient, TUser> tokenService, IssuedToken<TClient, TUser> token)
          throws Exception {
    return switch (token) {
      case IssuedToken.Access<TClient, TUser> a ->
          new IssuedToken.Access<>(tokenService.save(a.token()));
      case IssuedToken.WithRefresh<TClient, TUser> w ->
          new IssuedToken.WithRefresh<>(tokenService.saveRefreshToken(w.refresh()));
    };
  }

  /**
   * Runs a store's code or device-code exchange and settles its result by the one rule in {@code
   * spec/exchange.yaml}: an OAuth2 error with a status below 500, thrown or answered as {@code
   * Refused}, refuses the exchange and spends the code; any other exception, or a refused error of
   * 500 or more, is a store failure that is thrown and leaves the code claimable.
   *
   * @param exchange the store call
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the settled outcome
   * @throws Exception the store's failure
   */
  public static <TClient extends Client, TUser extends User>
      CodeExchangeOutcome<TClient, TUser> settleCodeExchange(
          Callable<CodeExchangeOutcome<TClient, TUser>> exchange) throws Exception {
    CodeExchangeOutcome<TClient, TUser> result;
    try {
      result = exchange.call();
    } catch (OAuth2Exception e) {
      if (e.code().status() < 500) {
        return new CodeExchangeOutcome.Refused<>(e);
      }
      throw e;
    }
    if (result == null) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR,
          "the token store's code exchange did not answer a CodeExchangeOutcome");
    }
    if (result instanceof CodeExchangeOutcome.Refused<TClient, TUser> refused
        && refused.error().code().status() >= 500) {
      throw refused.error();
    }
    return result;
  }

  /**
   * Reads the request's one RFC 8707 {@code resource} parameter.
   *
   * @param body the form body
   * @return the resource, or {@code null} when none was sent
   * @throws OAuth2Exception {@code invalid_target} when it repeats or is not an absolute URI
   *     without a fragment
   */
  static @Nullable String resourceIndicatorOf(Form body) {
    List<String> values = body.all("resource");
    if (values.isEmpty()) {
      return null;
    }
    if (values.size() != 1 || !ResourceIndicator.isValid(values.get(0))) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_TARGET, "invalid resource");
    }
    return values.get(0);
  }

  /**
   * Reads a resource-bound token back from the store and checks it kept its resource; a token that
   * lost it is revoked.
   *
   * @throws OAuth2Exception {@code invalid_grant} when the token is gone, {@code server_error} when
   *     the store changed the resource
   */
  static <TClient extends Client, TUser extends User> void assertStoredResource(
      TokenStore<TClient, TUser> tokenService,
      IssuedToken<TClient, TUser> saved,
      @Nullable String resource)
      throws Exception {
    StoredResource stored = storedResource(tokenService, saved, resource);
    if (stored == StoredResource.KEPT) {
      return;
    }
    try {
      tokenService.revoke(saved.token().accessToken().expose(), TokenTypeHint.ACCESS_TOKEN);
    } catch (Exception e) {
      if (e instanceof InterruptedException) {
        Thread.currentThread().interrupt();
      }
      // The refusal below is the answer; a failed cleanup must not replace it.
    }
    throw stored == StoredResource.GONE
        ? OAuth2Exception.of(ErrorCode.Standard.INVALID_GRANT, "grant was revoked")
        : OAuth2Exception.of(
            ErrorCode.Standard.SERVER_ERROR, "token storage did not preserve resource");
  }

  private enum StoredResource {
    KEPT,
    CHANGED,
    GONE
  }

  private static <TClient extends Client, TUser extends User> StoredResource storedResource(
      TokenStore<TClient, TUser> tokenService,
      IssuedToken<TClient, TUser> saved,
      @Nullable String resource)
      throws Exception {
    if (!java.util.Objects.equals(saved.token().resource(), resource)) {
      return StoredResource.CHANGED;
    }
    if (resource == null) {
      return StoredResource.KEPT;
    }
    Token<TClient, TUser> access = tokenService.getToken(saved.token().accessToken().expose());
    if (access == null) {
      return StoredResource.GONE;
    }
    if (!resource.equals(access.resource())) {
      return StoredResource.CHANGED;
    }
    if (!(saved instanceof IssuedToken.WithRefresh<TClient, TUser> withRefresh)) {
      return StoredResource.KEPT;
    }
    RefreshToken<TClient, TUser> refresh =
        tokenService.getRefreshToken(withRefresh.refresh().refreshToken().expose());
    if (refresh == null) {
      return StoredResource.GONE;
    }
    return resource.equals(refresh.token().resource())
        ? StoredResource.KEPT
        : StoredResource.CHANGED;
  }
}
