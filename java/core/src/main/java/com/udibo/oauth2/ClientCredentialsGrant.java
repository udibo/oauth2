package com.udibo.oauth2;

import java.time.Clock;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The client credentials grant (RFC 6749 §4.4): a confidential client exchanges its own credentials
 * for an access token. The token's user is whatever {@link ClientService#getUser} resolves for the
 * client, often none, and it is never issued a refresh token.
 *
 * {@snippet class="com.udibo.oauth2.snippets.GrantSnippets" region="client-credentials"}
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public final class ClientCredentialsGrant<TClient extends Client, TUser extends User>
    implements Grant<TClient, TUser, GrantServices<TClient, TUser>> {
  /** The grant type. */
  public static final String GRANT_TYPE = "client_credentials";

  private final GrantSettings settings;
  private final @Nullable ResourcePolicy<TClient, TUser> resourcePolicy;

  private ClientCredentialsGrant(Builder<TClient, TUser> b) {
    this.settings = new GrantSettings(false, b.clock);
    this.resourcePolicy = b.resourceIndicators;
  }

  /**
   * A builder with the defaults: the system clock and no resource indicators.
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
  public boolean issuesIdToken() {
    return false;
  }

  @Override
  public List<String> singletonParameters() {
    return List.of("scope");
  }

  /**
   * The settings; refresh tokens are never allowed.
   *
   * @return the settings
   */
  public GrantSettings settings() {
    return settings;
  }

  /**
   * Authenticates a confidential client: a request with no secret, or an empty one, is refused with
   * {@code invalid_client} before the client service is asked.
   */
  @Override
  public AuthenticatedClient<TClient> authenticateClient(
      TokenRequest request, GrantServices<TClient, TUser> services) throws InterruptedException {
    PresentedClientCredentials credentials =
        ClientAuthentication.extract(request.request(), request.body());
    Secret secret = credentials.clientSecret();
    if (secret == null || secret.isEmpty()) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_CLIENT, "client authentication failed");
    }
    return ClientAuthentication.authenticate(credentials, services.clientService());
  }

  @Override
  public IssuedToken<TClient, TUser> token(
      TokenRequest request,
      GrantServices<TClient, TUser> services,
      AuthenticatedClient<TClient> authenticated,
      TokenRequestBinding binding)
      throws Exception {
    TClient client = authenticated.client();
    Scope requested = Grants.parseScope(request.body().first("scope"));
    TUser user = services.clientService().getUser(client);
    Scope scope = Grants.acceptScope(client, user, requested, services.tokenPolicy());
    String resource = null;
    ResourcePolicy<TClient, TUser> policy = resourcePolicy;
    if (policy != null) {
      resource = Grants.resourceIndicatorOf(request.body());
      if (!policy.acceptedResource(
          client, user, resource, scope, new ResourcePolicyContext(GRANT_TYPE))) {
        throw OAuth2Exception.of(ErrorCode.Standard.INVALID_TARGET, "invalid resource");
      }
    }
    IssuedToken<TClient, TUser> token =
        Grants.generateToken(
            settings,
            services.tokenPolicy(),
            services.tokenGenerator(),
            GenerateTokenRequest.<TClient, TUser>builder(client)
                .user(user)
                .scope(scope)
                .resource(resource)
                .extensions(binding.extensions())
                .build());
    request.prepare(token.token());
    IssuedToken<TClient, TUser> saved = Grants.saveIssuedToken(services.tokenService(), token);
    if (policy != null && !Objects.equals(saved.token().resource(), resource)) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR, "token storage did not preserve resource");
    }
    return saved;
  }

  /**
   * Builds a {@link ClientCredentialsGrant}.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public static final class Builder<TClient extends Client, TUser extends User> {
    private Clock clock = Clock.systemUTC();
    private @Nullable ResourcePolicy<TClient, TUser> resourceIndicators;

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
     * Enables RFC 8707 resource indicators, decided by {@code value}.
     *
     * @param value the policy, or {@code null} to leave them off
     * @return this builder
     */
    public Builder<TClient, TUser> resourceIndicators(
        @Nullable ResourcePolicy<TClient, TUser> value) {
      this.resourceIndicators = value;
      return this;
    }

    /**
     * Builds the grant.
     *
     * @return the grant
     */
    public ClientCredentialsGrant<TClient, TUser> build() {
      return new ClientCredentialsGrant<>(this);
    }
  }
}
