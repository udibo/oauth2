package com.udibo.oauth2;

import java.time.Clock;
import java.util.List;
import java.util.Objects;

/**
 * The resource owner password credentials grant (RFC 6749 §4.3): the client sends the user's
 * username and password and receives a token for that user. Use it only where no redirect-based
 * flow is possible; it issues refresh tokens by default.
 *
 * {@snippet :
 * PasswordGrant<App, Person> grant = PasswordGrant.<App, Person>builder().build();
 * }
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public final class PasswordGrant<C extends Client, U extends User>
    implements Grant<C, U, PasswordGrantServices<C, U>> {
  /** The grant type. */
  public static final String GRANT_TYPE = "password";

  private final GrantSettings settings;

  private PasswordGrant(Builder<C, U> b) {
    this.settings = new GrantSettings(b.allowRefreshToken, b.clock);
  }

  /**
   * A builder with the defaults: refresh tokens allowed and the system clock.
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
    return PasswordGrantServices.class;
  }

  @Override
  public boolean issuesIdToken() {
    return true;
  }

  @Override
  public List<String> singletonParameters() {
    return List.of("username", "password", "scope");
  }

  /**
   * The settings.
   *
   * @return the settings
   */
  public GrantSettings settings() {
    return settings;
  }

  @Override
  public AuthenticatedClient<C> authenticateClient(
      TokenRequest request, PasswordGrantServices<C, U> services) throws InterruptedException {
    return ClientAuthentication.authenticateRequest(
        request.request(), request.body(), services.clientService());
  }

  /**
   * Checks the user's credentials and issues a token for them.
   *
   * @throws OAuth2Exception {@code invalid_request} without a username or password, {@code
   *     invalid_grant} when the user service does not authenticate them, {@code invalid_scope} when
   *     the policy rejects the scope
   */
  @Override
  public IssuedToken<C, U> token(
      TokenRequest request,
      PasswordGrantServices<C, U> services,
      AuthenticatedClient<C> authenticated,
      TokenRequestBinding binding)
      throws Exception {
    C client = authenticated.client();
    Form body = request.body();
    Scope requested = Grants.parseScope(body.first("scope"));
    String username = body.first("username");
    if (username == null || username.isEmpty()) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_REQUEST, "username parameter required");
    }
    String password = body.first("password");
    if (password == null || password.isEmpty()) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_REQUEST, "password parameter required");
    }
    U user = services.userService().getAuthenticated(username, password);
    if (user == null) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_GRANT, "user authentication failed");
    }
    Scope scope = Grants.acceptScope(client, user, requested, services.tokenPolicy());
    IssuedToken<C, U> token =
        Grants.generateToken(
            settings,
            services.tokenPolicy(),
            services.tokenGenerator(),
            GenerateTokenRequest.<C, U>builder(client)
                .user(user)
                .scope(scope)
                .extensions(binding.extensions())
                .build());
    request.prepare(token.token());
    return Grants.saveIssuedToken(services.tokenService(), token);
  }

  /**
   * Builds a {@link PasswordGrant}.
   *
   * @param <C> the application's client type
   * @param <U> the application's user type
   */
  public static final class Builder<C extends Client, U extends User> {
    private boolean allowRefreshToken = true;
    private Clock clock = Clock.systemUTC();

    private Builder() {}

    /**
     * Sets whether tokens come with a refresh token. {@code true} by default.
     *
     * @param value whether to issue refresh tokens
     * @return this builder
     */
    public Builder<C, U> allowRefreshToken(boolean value) {
      this.allowRefreshToken = value;
      return this;
    }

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
     * Builds the grant.
     *
     * @return the grant
     */
    public PasswordGrant<C, U> build() {
      return new PasswordGrant<>(this);
    }
  }
}
