package com.udibo.oauth2;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A device authorization request (RFC 8628) as a {@link DeviceAuthorizationService} stores it. Both
 * codes are {@link Secret}s, so printing the record never shows them. A record read by {@link
 * DeviceAuthorizationService#getByDeviceCode} may carry an empty {@link #userCode()}, and one read
 * by {@link DeviceAuthorizationService#getByUserCode} an empty {@link #deviceCode()}: a store that
 * keeps only code digests cannot recover the other code. {@link DeviceAuthorizationKey#of} names
 * the record by whichever code it carries.
 *
 * @param deviceCode the code the device polls with
 * @param userCode the code the user enters
 * @param expiresAt when both codes expire
 * @param client the client that started the request
 * @param scope the requested scope, or the scope the user approved, or {@code null}
 * @param interval the least time between polls; a {@code slow_down} answer raises it
 * @param authorized whether the user approved the request
 * @param user the user who approved it, or {@code null} while pending
 * @param denied whether the user denied the request
 * @param lastPolled when the device last polled, or {@code null}
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public record DeviceAuthorization<C extends Client, U extends User>(
    Secret deviceCode,
    Secret userCode,
    Instant expiresAt,
    C client,
    @Nullable Scope scope,
    Duration interval,
    boolean authorized,
    @Nullable U user,
    boolean denied,
    @Nullable Instant lastPolled) {
  /** Checks the required fields. */
  public DeviceAuthorization {
    Objects.requireNonNull(deviceCode, "deviceCode");
    Objects.requireNonNull(userCode, "userCode");
    Objects.requireNonNull(expiresAt, "expiresAt");
    Objects.requireNonNull(client, "client");
    Objects.requireNonNull(interval, "interval");
    if (interval.isNegative()) {
      throw new IllegalArgumentException("interval must not be negative");
    }
  }

  /**
   * A builder for a pending request from {@code client}, with every optional field empty.
   *
   * @param deviceCode the device code
   * @param userCode the user code
   * @param expiresAt when the codes expire
   * @param client the client
   * @param interval the least time between polls
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the builder
   */
  public static <C extends Client, U extends User> Builder<C, U> builder(
      Secret deviceCode, Secret userCode, Instant expiresAt, C client, Duration interval) {
    return new Builder<>(deviceCode, userCode, expiresAt, client, interval);
  }

  /**
   * A builder that starts from this record.
   *
   * @return the builder
   */
  public Builder<C, U> toBuilder() {
    Builder<C, U> b = new Builder<>(deviceCode, userCode, expiresAt, client, interval);
    b.scope = scope;
    b.authorized = authorized;
    b.user = user;
    b.denied = denied;
    b.lastPolled = lastPolled;
    return b;
  }

  /**
   * Builds a {@link DeviceAuthorization}.
   *
   * @param <C> the application's client type
   * @param <U> the application's user type
   */
  public static final class Builder<C extends Client, U extends User> {
    private Secret deviceCode;
    private Secret userCode;
    private Instant expiresAt;
    private final C client;
    private Duration interval;
    private @Nullable Scope scope;
    private boolean authorized;
    private @Nullable U user;
    private boolean denied;
    private @Nullable Instant lastPolled;

    private Builder(
        Secret deviceCode, Secret userCode, Instant expiresAt, C client, Duration interval) {
      this.deviceCode = deviceCode;
      this.userCode = userCode;
      this.expiresAt = expiresAt;
      this.client = client;
      this.interval = interval;
    }

    /**
     * Sets the device code.
     *
     * @param value the value
     * @return this builder
     */
    public Builder<C, U> deviceCode(Secret value) {
      this.deviceCode = value;
      return this;
    }

    /**
     * Sets the user code.
     *
     * @param value the value
     * @return this builder
     */
    public Builder<C, U> userCode(Secret value) {
      this.userCode = value;
      return this;
    }

    /**
     * Sets when the codes expire.
     *
     * @param value the value
     * @return this builder
     */
    public Builder<C, U> expiresAt(Instant value) {
      this.expiresAt = value;
      return this;
    }

    /**
     * Sets the least time between polls.
     *
     * @param value the value
     * @return this builder
     */
    public Builder<C, U> interval(Duration value) {
      this.interval = value;
      return this;
    }

    /**
     * Sets the scope.
     *
     * @param value the value, or {@code null}
     * @return this builder
     */
    public Builder<C, U> scope(@Nullable Scope value) {
      this.scope = value;
      return this;
    }

    /**
     * Sets whether the user approved the request.
     *
     * @param value the value
     * @return this builder
     */
    public Builder<C, U> authorized(boolean value) {
      this.authorized = value;
      return this;
    }

    /**
     * Sets the user who approved the request.
     *
     * @param value the value, or {@code null}
     * @return this builder
     */
    public Builder<C, U> user(@Nullable U value) {
      this.user = value;
      return this;
    }

    /**
     * Sets whether the user denied the request.
     *
     * @param value the value
     * @return this builder
     */
    public Builder<C, U> denied(boolean value) {
      this.denied = value;
      return this;
    }

    /**
     * Sets when the device last polled.
     *
     * @param value the value, or {@code null}
     * @return this builder
     */
    public Builder<C, U> lastPolled(@Nullable Instant value) {
      this.lastPolled = value;
      return this;
    }

    /**
     * Builds the record.
     *
     * @return the record
     */
    public DeviceAuthorization<C, U> build() {
      return new DeviceAuthorization<>(
          deviceCode,
          userCode,
          expiresAt,
          client,
          scope,
          interval,
          authorized,
          user,
          denied,
          lastPolled);
    }
  }
}
