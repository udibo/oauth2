package com.udibo.oauth2;

import java.time.Instant;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What a grant asks {@link Grants#generateToken} to issue.
 *
 * @param client the client the token is issued to
 * @param user the resource owner, or {@code null} for a token the client holds as its own resource
 *     owner (client credentials), which is never issued a refresh token
 * @param scope the granted scope, or {@code null}
 * @param authenticationContext the verified authentication event, or {@code null}; dropped for a
 *     token with no user
 * @param familyExpiresAt the ceiling of an existing rotation family the token joins, or {@code
 *     null}; the expiries are clamped to it before the access token is minted
 * @param resource the exact URI the resource policy accepted, or {@code null}
 * @param extensions claims the token states, such as an actor or a DPoP key
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public record GenerateTokenRequest<C extends Client, U extends User>(
    C client,
    @Nullable U user,
    @Nullable Scope scope,
    @Nullable AuthenticationContext authenticationContext,
    @Nullable Instant familyExpiresAt,
    @Nullable String resource,
    AccessTokenExtensions extensions) {
  /** Checks the required fields. */
  public GenerateTokenRequest {
    Objects.requireNonNull(client, "client");
    Objects.requireNonNull(extensions, "extensions");
  }

  /**
   * A builder for {@code client}.
   *
   * @param client the client
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the builder
   */
  public static <C extends Client, U extends User> Builder<C, U> builder(C client) {
    return new Builder<>(client);
  }

  /**
   * Builds a {@link GenerateTokenRequest}.
   *
   * @param <C> the application's client type
   * @param <U> the application's user type
   */
  public static final class Builder<C extends Client, U extends User> {
    private final C client;
    private @Nullable U user;
    private @Nullable Scope scope;
    private @Nullable AuthenticationContext authenticationContext;
    private @Nullable Instant familyExpiresAt;
    private @Nullable String resource;
    private AccessTokenExtensions extensions = AccessTokenExtensions.NONE;

    private Builder(C client) {
      this.client = Objects.requireNonNull(client, "client");
    }

    /**
     * Sets the resource owner.
     *
     * @param value the user, or {@code null}
     * @return this builder
     */
    public Builder<C, U> user(@Nullable U value) {
      this.user = value;
      return this;
    }

    /**
     * Sets the granted scope.
     *
     * @param value the scope, or {@code null}
     * @return this builder
     */
    public Builder<C, U> scope(@Nullable Scope value) {
      this.scope = value;
      return this;
    }

    /**
     * Sets the authentication event.
     *
     * @param value the event, or {@code null}
     * @return this builder
     */
    public Builder<C, U> authenticationContext(@Nullable AuthenticationContext value) {
      this.authenticationContext = value;
      return this;
    }

    /**
     * Sets the ceiling of the rotation family the token joins.
     *
     * @param value the ceiling, or {@code null}
     * @return this builder
     */
    public Builder<C, U> familyExpiresAt(@Nullable Instant value) {
      this.familyExpiresAt = value;
      return this;
    }

    /**
     * Sets the bound resource.
     *
     * @param value the resource, or {@code null}
     * @return this builder
     */
    public Builder<C, U> resource(@Nullable String value) {
      this.resource = value;
      return this;
    }

    /**
     * Sets the extensions.
     *
     * @param value the extensions
     * @return this builder
     */
    public Builder<C, U> extensions(AccessTokenExtensions value) {
      this.extensions = Objects.requireNonNull(value, "extensions");
      return this;
    }

    /**
     * Builds the request.
     *
     * @return the request
     */
    public GenerateTokenRequest<C, U> build() {
      return new GenerateTokenRequest<>(
          client, user, scope, authenticationContext, familyExpiresAt, resource, extensions);
    }
  }
}
