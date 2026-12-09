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
 * {@snippet :
 * ClientCredentialsGrant<App, Person> grant = ClientCredentialsGrant.<App, Person>builder().build();
 * }
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public final class ClientCredentialsGrant<C extends Client, U extends User>
    implements Grant<C, U, GrantServices<C, U>> {
  /** The grant type. */
  public static final String GRANT_TYPE = "client_credentials";

  private final GrantSettings settings;
  private final @Nullable ResourcePolicy<C, U> resourcePolicy;

  private ClientCredentialsGrant(Builder<C, U> b) {
    this.settings = new GrantSettings(false, b.clock);
    this.resourcePolicy = b.resourceIndicators;
  }

  /**
   * A builder with the defaults: the system clock and no resource indicators.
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
  public AuthenticatedClient<C> authenticateClient(
      TokenRequest request, GrantServices<C, U> services) throws InterruptedException {
    PresentedClientCredentials credentials =
        ClientAuthentication.extract(request.request(), request.body());
    Secret secret = credentials.clientSecret();
    if (secret == null || secret.isEmpty()) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_CLIENT, "client authentication failed");
    }
    return ClientAuthentication.authenticate(credentials, services.clientService());
  }

  @Override
  public IssuedToken<C, U> token(
      TokenRequest request,
      GrantServices<C, U> services,
      AuthenticatedClient<C> authenticated,
      TokenRequestBinding binding)
      throws Exception {
    C client = authenticated.client();
    Scope requested = Grants.parseScope(request.body().first("scope"));
    U user = services.clientService().getUser(client);
    Scope scope = Grants.acceptScope(client, user, requested, services.tokenPolicy());
    String resource = null;
    ResourcePolicy<C, U> policy = resourcePolicy;
    if (policy != null) {
      resource = Grants.resourceIndicatorOf(request.body());
      if (!policy.acceptedResource(
          client, user, resource, scope, new ResourcePolicyContext(GRANT_TYPE))) {
        throw OAuth2Exception.of(ErrorCode.Standard.INVALID_TARGET, "invalid resource");
      }
    }
    IssuedToken<C, U> token =
        Grants.generateToken(
            settings,
            services.tokenPolicy(),
            services.tokenGenerator(),
            GenerateTokenRequest.<C, U>builder(client)
                .user(user)
                .scope(scope)
                .resource(resource)
                .extensions(binding.extensions())
                .build());
    request.prepare(token.token());
    IssuedToken<C, U> saved = Grants.saveIssuedToken(services.tokenService(), token);
    if (policy != null && !Objects.equals(saved.token().resource(), resource)) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR, "token storage did not preserve resource");
    }
    return saved;
  }

  /**
   * Builds a {@link ClientCredentialsGrant}.
   *
   * @param <C> the application's client type
   * @param <U> the application's user type
   */
  public static final class Builder<C extends Client, U extends User> {
    private Clock clock = Clock.systemUTC();
    private @Nullable ResourcePolicy<C, U> resourceIndicators;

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
     * Enables RFC 8707 resource indicators, decided by {@code value}.
     *
     * @param value the policy, or {@code null} to leave them off
     * @return this builder
     */
    public Builder<C, U> resourceIndicators(@Nullable ResourcePolicy<C, U> value) {
      this.resourceIndicators = value;
      return this;
    }

    /**
     * Builds the grant.
     *
     * @return the grant
     */
    public ClientCredentialsGrant<C, U> build() {
      return new ClientCredentialsGrant<>(this);
    }
  }
}
