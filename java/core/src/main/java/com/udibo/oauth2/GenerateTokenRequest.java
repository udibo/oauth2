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
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public record GenerateTokenRequest<TClient extends Client, TUser extends User>(
    TClient client,
    @Nullable TUser user,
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
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the builder
   */
  public static <TClient extends Client, TUser extends User> Builder<TClient, TUser> builder(
      TClient client) {
    return new Builder<>(client);
  }

  /**
   * Builds a {@link GenerateTokenRequest}.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public static final class Builder<TClient extends Client, TUser extends User> {
    private final TClient client;
    private @Nullable TUser user;
    private @Nullable Scope scope;
    private @Nullable AuthenticationContext authenticationContext;
    private @Nullable Instant familyExpiresAt;
    private @Nullable String resource;
    private AccessTokenExtensions extensions = AccessTokenExtensions.NONE;

    private Builder(TClient client) {
      this.client = Objects.requireNonNull(client, "client");
    }

    /**
     * Sets the resource owner.
     *
     * @param value the user, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> user(@Nullable TUser value) {
      this.user = value;
      return this;
    }

    /**
     * Sets the granted scope.
     *
     * @param value the scope, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> scope(@Nullable Scope value) {
      this.scope = value;
      return this;
    }

    /**
     * Sets the authentication event.
     *
     * @param value the event, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> authenticationContext(@Nullable AuthenticationContext value) {
      this.authenticationContext = value;
      return this;
    }

    /**
     * Sets the ceiling of the rotation family the token joins.
     *
     * @param value the ceiling, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> familyExpiresAt(@Nullable Instant value) {
      this.familyExpiresAt = value;
      return this;
    }

    /**
     * Sets the bound resource.
     *
     * @param value the resource, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> resource(@Nullable String value) {
      this.resource = value;
      return this;
    }

    /**
     * Sets the extensions.
     *
     * @param value the extensions
     * @return this builder
     */
    public Builder<TClient, TUser> extensions(AccessTokenExtensions value) {
      this.extensions = Objects.requireNonNull(value, "extensions");
      return this;
    }

    /**
     * Builds the request.
     *
     * @return the request
     */
    public GenerateTokenRequest<TClient, TUser> build() {
      return new GenerateTokenRequest<>(
          client, user, scope, authenticationContext, familyExpiresAt, resource, extensions);
    }
  }
}
