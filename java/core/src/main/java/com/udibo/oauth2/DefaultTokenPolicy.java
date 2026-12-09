package com.udibo.oauth2;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A {@link TokenPolicy} with fixed lifetimes that accepts the requested scope unchanged.
 *
 * <ul>
 *   <li>Access tokens expire {@code accessTokenLifetime} after issue (1 hour by default), refresh
 *       tokens {@code refreshTokenLifetime} after (14 days by default).
 *   <li>A rotation family ends {@code refreshTokenMaxLifetime} after its anchor, or never when that
 *       is not set.
 * </ul>
 *
 * <p>Wrap it to decide scope or lifetimes per client.
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public final class DefaultTokenPolicy<C extends Client, U extends User>
    implements TokenPolicy<C, U> {
  /** The default access token lifetime: 1 hour. */
  public static final Duration DEFAULT_ACCESS_TOKEN_LIFETIME = Duration.ofHours(1);

  /** The default refresh token lifetime: 14 days. */
  public static final Duration DEFAULT_REFRESH_TOKEN_LIFETIME = Duration.ofDays(14);

  private final Duration accessTokenLifetime;
  private final Duration refreshTokenLifetime;
  private final @Nullable Duration refreshTokenMaxLifetime;
  private final Clock clock;

  private DefaultTokenPolicy(Builder<C, U> b) {
    this.accessTokenLifetime = b.accessTokenLifetime;
    this.refreshTokenLifetime = b.refreshTokenLifetime;
    this.refreshTokenMaxLifetime = b.refreshTokenMaxLifetime;
    this.clock = b.clock;
  }

  /**
   * A policy with the default lifetimes and no family cap.
   *
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the policy
   */
  public static <C extends Client, U extends User> DefaultTokenPolicy<C, U> create() {
    return DefaultTokenPolicy.<C, U>builder().build();
  }

  /**
   * A builder starting from the defaults.
   *
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the builder
   */
  public static <C extends Client, U extends User> Builder<C, U> builder() {
    return new Builder<>();
  }

  @Override
  public ScopeDecision acceptedScope(C client, @Nullable U user, @Nullable Scope scope) {
    return ScopeDecision.accept();
  }

  @Override
  public Instant accessTokenExpiresAt(C client, @Nullable U user, @Nullable Scope scope) {
    return clock.instant().plus(accessTokenLifetime);
  }

  @Override
  public Instant refreshTokenExpiresAt(C client, U user, @Nullable Scope scope) {
    return clock.instant().plus(refreshTokenLifetime);
  }

  @Override
  public @Nullable Instant refreshTokenFamilyExpiresAt(
      C client, @Nullable U user, Instant familyCreatedAt, @Nullable Scope scope) {
    Duration max = refreshTokenMaxLifetime;
    return max == null ? null : familyCreatedAt.plus(max);
  }

  /**
   * Builds a {@link DefaultTokenPolicy}.
   *
   * @param <C> the application's client type
   * @param <U> the application's user type
   */
  public static final class Builder<C extends Client, U extends User> {
    private Duration accessTokenLifetime = DEFAULT_ACCESS_TOKEN_LIFETIME;
    private Duration refreshTokenLifetime = DEFAULT_REFRESH_TOKEN_LIFETIME;
    private @Nullable Duration refreshTokenMaxLifetime;
    private Clock clock = Clock.systemUTC();

    private Builder() {}

    /**
     * Sets the access token lifetime.
     *
     * @param value a positive duration
     * @return this builder
     */
    public Builder<C, U> accessTokenLifetime(Duration value) {
      this.accessTokenLifetime = positive(value, "accessTokenLifetime");
      return this;
    }

    /**
     * Sets the refresh token lifetime.
     *
     * @param value a positive duration
     * @return this builder
     */
    public Builder<C, U> refreshTokenLifetime(Duration value) {
      this.refreshTokenLifetime = positive(value, "refreshTokenLifetime");
      return this;
    }

    /**
     * Caps a rotation family's absolute lifetime from its anchor; {@code null} leaves families
     * uncapped, so rotation extends a family indefinitely. Must be at least the refresh token
     * lifetime.
     *
     * @param value a positive duration, or {@code null}
     * @return this builder
     */
    public Builder<C, U> refreshTokenMaxLifetime(@Nullable Duration value) {
      this.refreshTokenMaxLifetime =
          value == null ? null : positive(value, "refreshTokenMaxLifetime");
      return this;
    }

    /**
     * Sets the clock expiries are dated from.
     *
     * @param value the clock
     * @return this builder
     */
    public Builder<C, U> clock(Clock value) {
      this.clock = Objects.requireNonNull(value, "clock");
      return this;
    }

    /**
     * Builds the policy.
     *
     * @return the policy
     * @throws IllegalArgumentException when the refresh token lifetime exceeds the family cap,
     *     which would truncate every issued refresh token
     */
    public DefaultTokenPolicy<C, U> build() {
      Duration max = refreshTokenMaxLifetime;
      if (max != null && refreshTokenLifetime.compareTo(max) > 0) {
        throw new IllegalArgumentException(
            "refreshTokenLifetime must not exceed refreshTokenMaxLifetime");
      }
      return new DefaultTokenPolicy<>(this);
    }

    private static Duration positive(Duration value, String name) {
      Objects.requireNonNull(value, name);
      if (value.isNegative() || value.isZero()) {
        throw new IllegalArgumentException(name + " must be positive");
      }
      return value;
    }
  }
}
