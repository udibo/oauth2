package com.udibo.oauth2;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The device authorization grant (RFC 8628), for devices without a browser or with limited input:
 * the device gets a device code and a user code, the user approves on another device, and the
 * device polls the token endpoint with the device code until the request is approved, denied or
 * expired. It issues refresh tokens by default.
 *
 * {@snippet class="com.udibo.oauth2.snippets.GrantSnippets" region="device"}
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc8628">RFC 8628</a>
 */
public final class DeviceAuthorizationGrant<TClient extends Client, TUser extends User>
    implements Grant<TClient, TUser, DeviceAuthorizationGrantServices<TClient, TUser>> {
  /** The grant type. */
  public static final String GRANT_TYPE = GrantType.Standard.DEVICE_CODE.value();

  /** How much a {@code slow_down} answer raises the interval (RFC 8628 section 3.5). */
  static final Duration SLOW_DOWN_STEP = Duration.ofSeconds(5);

  private static final System.Logger LOG = System.getLogger("com.udibo.oauth2");

  private final GrantSettings settings;

  private DeviceAuthorizationGrant(Builder<TClient, TUser> b) {
    this.settings = new GrantSettings(b.allowRefreshToken, b.clock);
  }

  /**
   * A builder with the defaults: refresh tokens allowed and the system clock.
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
    return DeviceAuthorizationGrantServices.class;
  }

  @Override
  public boolean issuesIdToken() {
    return true;
  }

  @Override
  public List<String> singletonParameters() {
    return List.of("device_code");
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
   * Starts a device authorization (RFC 8628 section 3.1): generates both codes and the expiry, and
   * saves a pending authorization the user can approve. The device authorization endpoint calls it.
   *
   * @param client the client
   * @param deviceAuthorizationService the device authorization service
   * @param scope the requested scope, or {@code null}
   * @return the saved authorization
   * @throws Exception when a code cannot be generated or the store fails
   */
  public DeviceAuthorization<TClient, TUser> initiateDeviceAuthorization(
      TClient client,
      DeviceAuthorizationService<TClient, TUser> deviceAuthorizationService,
      @Nullable Scope scope)
      throws Exception {
    DeviceAuthorization<TClient, TUser> authorization =
        DeviceAuthorization.<TClient, TUser>builder(
                Secret.of(deviceAuthorizationService.generateDeviceCode(client, scope)),
                Secret.of(deviceAuthorizationService.generateUserCode(client, scope)),
                deviceAuthorizationService.expiresAt(client, scope),
                client,
                deviceAuthorizationService.interval())
            .scope(scope)
            .build();
    return deviceAuthorizationService.save(authorization);
  }

  @Override
  public AuthenticatedClient<TClient> authenticateClient(
      TokenRequest request, DeviceAuthorizationGrantServices<TClient, TUser> services)
      throws InterruptedException {
    return ClientAuthentication.authenticateRequest(
        request.request(), request.body(), services.clientService());
  }

  /**
   * Answers one poll of the device code.
   *
   * <p>Ownership is checked before the authorization is acted on: a client polling a device code
   * issued to another client is refused {@code invalid_grant} whether the code is live or expired,
   * and the record is left untouched.
   *
   * <p>The device code is claimed once the user has approved, and the claim and the token's save
   * are one call to {@link DeviceCodeTokenStore#exchangeDeviceCode}, so concurrent polls of one
   * approved code cannot both get a token, and a save that fails leaves the approval for the next
   * poll. A token that cannot be generated spends it. Before issuing, the stored scope goes through
   * {@link TokenPolicy#acceptedScope} for the approving user: a refusal spends the approval and
   * answers {@code invalid_scope}, a scope within the approved one replaces it, a scope the user
   * did not approve spends the approval and answers {@code invalid_scope}, and an exception from
   * the policy leaves the approval for the next poll, which must still wait out the interval. A
   * failed exchange counts as a poll the same way.
   *
   * <p>Recording the poll time is bookkeeping for {@code slow_down} only. When {@link
   * DeviceAuthorizationService#updateLastPolled} throws for a record that is gone, the poll is
   * refused {@code invalid_grant} rather than with the store's error.
   *
   * @throws OAuth2Exception {@code invalid_request} without a device code; {@code invalid_grant}
   *     for an unknown code, one issued to another client, or one another poll claimed; {@code
   *     expired_token}; {@code slow_down}; {@code invalid_scope}; {@code access_denied} with status
   *     400 when the user denied; {@code authorization_pending} while the user has not decided
   */
  @Override
  public IssuedToken<TClient, TUser> token(
      TokenRequest request,
      DeviceAuthorizationGrantServices<TClient, TUser> services,
      AuthenticatedClient<TClient> authenticated,
      TokenRequestBinding binding)
      throws Exception {
    TClient client = authenticated.client();
    DeviceAuthorizationService<TClient, TUser> devices = services.deviceAuthorizationService();
    String deviceCode = request.body().first("device_code");
    if (deviceCode == null) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.INVALID_REQUEST, "device_code parameter required");
    }
    if (Secret.isPlaceholder(deviceCode)) {
      throw invalidGrant("invalid device_code");
    }
    DeviceAuthorization<TClient, TUser> authorization = devices.getByDeviceCode(deviceCode);
    if (authorization == null) {
      throw invalidGrant("invalid device_code");
    }
    if (!authorization.client().id().equals(client.id())) {
      throw invalidGrant("device_code was issued to another client");
    }
    DeviceAuthorizationKey key = new DeviceAuthorizationKey.DeviceCode(Secret.of(deviceCode));
    Instant now = settings.clock().instant();
    if (Expiry.isStoredExpired(authorization.expiresAt(), now, Duration.ZERO)) {
      devices.revoke(key);
      throw OAuth2Exception.of(ErrorCode.Standard.EXPIRED_TOKEN, "device_code has expired");
    }
    Instant lastPolled = authorization.lastPolled();
    if (lastPolled != null
        && Duration.between(lastPolled, now).compareTo(authorization.interval()) < 0) {
      recordPoll(devices, key, deviceCode, authorization.interval().plus(SLOW_DOWN_STEP));
      throw OAuth2Exception.of(ErrorCode.Standard.SLOW_DOWN, "polling too frequently");
    }
    if (authorization.denied()) {
      devices.revoke(key);
      throw OAuth2Exception.builder(ErrorCode.Standard.ACCESS_DENIED)
          .description("authorization request was denied")
          .status(400)
          .build();
    }
    TUser user = authorization.user();
    if (!authorization.authorized() || user == null) {
      recordPoll(devices, key, deviceCode, authorization.interval());
      throw OAuth2Exception.of(
          ErrorCode.Standard.AUTHORIZATION_PENDING,
          "authorization request is pending user approval");
    }
    Scope scope =
        acceptedScopeOrSpend(devices, key, deviceCode, authorization, client, user, services);
    IssuedToken<TClient, TUser> token;
    try {
      token =
          Grants.generateToken(
              settings,
              services.tokenPolicy(),
              services.tokenGenerator(),
              GenerateTokenRequest.<TClient, TUser>builder(client)
                  .user(user)
                  .scope(scope)
                  .extensions(binding.extensions())
                  .build());
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      devices.revoke(key);
      throw e;
    }
    request.prepare(token.token());
    IssuedToken<TClient, TUser> toSave = token;
    CodeExchangeOutcome<TClient, TUser> exchange;
    try {
      exchange =
          Grants.settleCodeExchange(
              () -> services.tokenService().exchangeDeviceCode(deviceCode, authorization, toSave));
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      recordPollQuietly(devices, key, deviceCode, authorization.interval());
      throw e;
    }
    return switch (exchange) {
      case CodeExchangeOutcome.Exchanged<TClient, TUser> e -> e.token();
      case CodeExchangeOutcome.Claimed<TClient, TUser> c ->
          throw invalidGrant("device_code already used");
      case CodeExchangeOutcome.Refused<TClient, TUser> r -> {
        consumeRefused(devices, key);
        throw r.error();
      }
    };
  }

  private @Nullable Scope acceptedScopeOrSpend(
      DeviceAuthorizationService<TClient, TUser> devices,
      DeviceAuthorizationKey key,
      String deviceCode,
      DeviceAuthorization<TClient, TUser> authorization,
      TClient client,
      TUser user,
      DeviceAuthorizationGrantServices<TClient, TUser> services)
      throws Exception {
    Scope approved = authorization.scope();
    Scope accepted;
    try {
      accepted = Grants.acceptScope(client, user, approved, services.tokenPolicy());
    } catch (OAuth2Exception e) {
      if (e.code() == ErrorCode.Standard.INVALID_SCOPE) {
        devices.revoke(key);
      } else {
        recordPollQuietly(devices, key, deviceCode, authorization.interval());
      }
      throw e;
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      recordPollQuietly(devices, key, deviceCode, authorization.interval());
      throw e;
    }
    if (accepted != null
        && !accepted.isEmpty()
        && (approved == null || !approved.containsAll(accepted))) {
      devices.revoke(key);
      throw OAuth2Exception.of(
          ErrorCode.Standard.INVALID_SCOPE, "accepted scope exceeds the approved scope");
    }
    return accepted;
  }

  // Records the poll; a failure for a record that is gone means another poll claimed it.
  private static <TClient extends Client, TUser extends User> void recordPoll(
      DeviceAuthorizationService<TClient, TUser> devices,
      DeviceAuthorizationKey key,
      String deviceCode,
      Duration interval)
      throws Exception {
    try {
      devices.updateLastPolled(key, interval);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      DeviceAuthorization<TClient, TUser> stillStored;
      try {
        stillStored = devices.getByDeviceCode(deviceCode);
      } catch (InterruptedException interrupted) {
        throw interrupted;
      } catch (Exception lookup) {
        e.addSuppressed(lookup);
        throw e;
      }
      if (stillStored != null) {
        throw e;
      }
      throw invalidGrant("device_code already used");
    }
  }

  private static <TClient extends Client, TUser extends User> void recordPollQuietly(
      DeviceAuthorizationService<TClient, TUser> devices,
      DeviceAuthorizationKey key,
      String deviceCode,
      Duration interval)
      throws InterruptedException {
    try {
      recordPoll(devices, key, deviceCode, interval);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      // The original failure is the answer; the poll time is bookkeeping.
    }
  }

  private static <TClient extends Client, TUser extends User> void consumeRefused(
      DeviceAuthorizationService<TClient, TUser> devices, DeviceAuthorizationKey key)
      throws InterruptedException {
    try {
      devices.revoke(key);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      LOG.log(
          System.Logger.Level.WARNING,
          "[udibo-oauth2] could not consume the device code of a refused exchange: "
              + e.getClass().getName());
    }
  }

  private static OAuth2Exception invalidGrant(String description) {
    return OAuth2Exception.of(ErrorCode.Standard.INVALID_GRANT, description);
  }

  /**
   * Builds a {@link DeviceAuthorizationGrant}.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public static final class Builder<TClient extends Client, TUser extends User> {
    private boolean allowRefreshToken = true;
    private Clock clock = Clock.systemUTC();

    private Builder() {}

    /**
     * Sets whether tokens come with a refresh token. {@code true} by default.
     *
     * @param value whether to issue refresh tokens
     * @return this builder
     */
    public Builder<TClient, TUser> allowRefreshToken(boolean value) {
      this.allowRefreshToken = value;
      return this;
    }

    /**
     * Sets the clock expiry and polling intervals read.
     *
     * @param value the clock
     * @return this builder
     */
    public Builder<TClient, TUser> clock(Clock value) {
      this.clock = Objects.requireNonNull(value, "clock");
      return this;
    }

    /**
     * Builds the grant.
     *
     * @return the grant
     */
    public DeviceAuthorizationGrant<TClient, TUser> build() {
      return new DeviceAuthorizationGrant<>(this);
    }
  }
}
