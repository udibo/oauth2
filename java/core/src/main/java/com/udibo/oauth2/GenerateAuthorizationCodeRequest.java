package com.udibo.oauth2;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What the authorization endpoint asks {@link AuthorizationCodeGrant#generateAuthorizationCode} to
 * issue.
 *
 * @param client the client
 * @param user the signed-in user
 * @param scope the consented scope, or {@code null}
 * @param redirectUri the redirect URI the request named, or {@code null}
 * @param challenge the PKCE code challenge, or {@code null}
 * @param challengeMethod the PKCE method, or {@code null}
 * @param nonce the OpenID Connect nonce, or {@code null}
 * @param authenticationContext the sign-in event, or {@code null}
 * @param resource the RFC 8707 resource the policy accepted, or {@code null}
 * @param actor the RFC 8693 actor the code carries, or {@code null}
 * @param dpopJkt the RFC 9449 section 10 thumbprint, or {@code null} for an unbound code
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public record GenerateAuthorizationCodeRequest<TClient extends Client, TUser extends User>(
    TClient client,
    TUser user,
    @Nullable Scope scope,
    @Nullable String redirectUri,
    @Nullable String challenge,
    @Nullable String challengeMethod,
    @Nullable String nonce,
    @Nullable AuthenticationContext authenticationContext,
    @Nullable String resource,
    @Nullable ActorClaim actor,
    @Nullable String dpopJkt) {
  /**
   * Creates an unbound code or request.
   *
   * @param client the client
   * @param user the signed-in user
   * @param scope the consented scope, or {@code null}
   * @param redirectUri the redirect URI the request named, or {@code null}
   * @param challenge the PKCE code challenge, or {@code null}
   * @param challengeMethod the PKCE method, or {@code null}
   * @param nonce the OpenID Connect nonce, or {@code null}
   * @param authenticationContext the sign-in event, or {@code null}
   * @param resource the RFC 8707 resource the policy accepted, or {@code null}
   * @param actor the RFC 8693 actor the code carries, or {@code null}
   */
  public GenerateAuthorizationCodeRequest(
      TClient client,
      TUser user,
      @Nullable Scope scope,
      @Nullable String redirectUri,
      @Nullable String challenge,
      @Nullable String challengeMethod,
      @Nullable String nonce,
      @Nullable AuthenticationContext authenticationContext,
      @Nullable String resource,
      @Nullable ActorClaim actor) {
    this(
        client,
        user,
        scope,
        redirectUri,
        challenge,
        challengeMethod,
        nonce,
        authenticationContext,
        resource,
        actor,
        null);
  }

  /** Checks the required fields. */
  public GenerateAuthorizationCodeRequest {
    Objects.requireNonNull(client, "client");
    Objects.requireNonNull(user, "user");
  }

  /**
   * A builder for {@code client} and {@code user}.
   *
   * @param client the client
   * @param user the user
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the builder
   */
  public static <TClient extends Client, TUser extends User> Builder<TClient, TUser> builder(
      TClient client, TUser user) {
    return new Builder<>(client, user);
  }

  /**
   * Builds a {@link GenerateAuthorizationCodeRequest}.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public static final class Builder<TClient extends Client, TUser extends User> {
    private final TClient client;
    private final TUser user;
    private @Nullable Scope scope;
    private @Nullable String redirectUri;
    private @Nullable String challenge;
    private @Nullable String challengeMethod;
    private @Nullable String nonce;
    private @Nullable AuthenticationContext authenticationContext;
    private @Nullable String resource;
    private @Nullable String dpopJkt;
    private @Nullable ActorClaim actor;

    private Builder(TClient client, TUser user) {
      this.client = Objects.requireNonNull(client, "client");
      this.user = Objects.requireNonNull(user, "user");
    }

    /**
     * Sets the key required to exchange this code.
     *
     * @param value the SHA-256 JWK thumbprint, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> dpopJkt(@Nullable String value) {
      this.dpopJkt = value;
      return this;
    }

    /**
     * Sets the scope.
     *
     * @param value the scope, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> scope(@Nullable Scope value) {
      this.scope = value;
      return this;
    }

    /**
     * Sets the redirect URI.
     *
     * @param value the URI, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> redirectUri(@Nullable String value) {
      this.redirectUri = value;
      return this;
    }

    /**
     * Sets the PKCE challenge and method.
     *
     * @param value the challenge, or {@code null}
     * @param method the method, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> challenge(@Nullable String value, @Nullable String method) {
      this.challenge = value;
      this.challengeMethod = method;
      return this;
    }

    /**
     * Sets the nonce.
     *
     * @param value the nonce, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> nonce(@Nullable String value) {
      this.nonce = value;
      return this;
    }

    /**
     * Sets the sign-in event.
     *
     * @param value the event, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> authenticationContext(@Nullable AuthenticationContext value) {
      this.authenticationContext = value;
      return this;
    }

    /**
     * Sets the resource.
     *
     * @param value the resource, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> resource(@Nullable String value) {
      this.resource = value;
      return this;
    }

    /**
     * Sets the actor.
     *
     * @param value the actor, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> actor(@Nullable ActorClaim value) {
      this.actor = value;
      return this;
    }

    /**
     * Builds the request.
     *
     * @return the request
     */
    public GenerateAuthorizationCodeRequest<TClient, TUser> build() {
      return new GenerateAuthorizationCodeRequest<>(
          client,
          user,
          scope,
          redirectUri,
          challenge,
          challengeMethod,
          nonce,
          authenticationContext,
          resource,
          actor,
          dpopJkt);
    }
  }
}
