package com.udibo.oauth2;

import java.time.Instant;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * An authorization code the authorization server issued, as an {@link AuthorizationCodeService}
 * stores it. The code is a {@link Secret}, so printing the record never shows it.
 *
 * @param code the code
 * @param expiresAt when the code expires
 * @param client the client that requested authorization
 * @param user the user who authorized the request
 * @param scope the scope that was authorized, or {@code null}
 * @param redirectUri the redirect URI of the authorization request, or {@code null}
 * @param challenge the PKCE code challenge, or {@code null}
 * @param challengeMethod the PKCE challenge method, {@code S256} or {@code plain}, or {@code null}
 * @param nonce the OpenID Connect nonce, echoed into the ID token, or {@code null}
 * @param authenticationContext the authentication event captured at issuance; stores must persist
 *     and restore it, or {@code null}
 * @param resource the exact resource URI (RFC 8707) the request named and the resource policy
 *     accepted; stores must restore it unchanged, since the grant refuses a code that lost it, or
 *     {@code null}
 * @param actor the RFC 8693 actor acting for the user; stores must restore it unchanged, since the
 *     grant refuses a code that lost it, or {@code null}
 * @param dpopJkt the RFC 9449 section 10 thumbprint, or {@code null} for an unbound code
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public record AuthorizationCode<TClient extends Client, TUser extends User>(
    Secret code,
    Instant expiresAt,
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
   * @param code the code
   * @param expiresAt when the code expires
   * @param client the client that requested authorization
   * @param user the user who authorized the request
   * @param scope the scope that was authorized, or {@code null}
   * @param redirectUri the redirect URI of the authorization request, or {@code null}
   * @param challenge the PKCE code challenge, or {@code null}
   * @param challengeMethod the PKCE challenge method, {@code S256} or {@code plain}, or {@code
   *     null}
   * @param nonce the OpenID Connect nonce, echoed into the ID token, or {@code null}
   * @param authenticationContext the authentication event captured at issuance; stores must persist
   *     and restore it, or {@code null}
   * @param resource the exact resource URI (RFC 8707) the request named and the resource policy
   *     accepted; stores must restore it unchanged, since the grant refuses a code that lost it, or
   *     {@code null}
   * @param actor the RFC 8693 actor acting for the user; stores must restore it unchanged, since
   *     the grant refuses a code that lost it, or {@code null}
   */
  public AuthorizationCode(
      Secret code,
      Instant expiresAt,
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
        code,
        expiresAt,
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
  public AuthorizationCode {
    Objects.requireNonNull(code, "code");
    Objects.requireNonNull(expiresAt, "expiresAt");
    Objects.requireNonNull(client, "client");
    Objects.requireNonNull(user, "user");
  }

  /**
   * A builder for a code issued to {@code client} for {@code user}, with every optional field
   * empty.
   *
   * @param code the code
   * @param expiresAt when the code expires
   * @param client the client
   * @param user the user
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the builder
   */
  public static <TClient extends Client, TUser extends User> Builder<TClient, TUser> builder(
      Secret code, Instant expiresAt, TClient client, TUser user) {
    return new Builder<>(code, expiresAt, client, user);
  }

  /**
   * A builder that starts from this code.
   *
   * @return the builder
   */
  public Builder<TClient, TUser> toBuilder() {
    Builder<TClient, TUser> b = new Builder<>(code, expiresAt, client, user);
    b.scope = scope;
    b.redirectUri = redirectUri;
    b.challenge = challenge;
    b.challengeMethod = challengeMethod;
    b.nonce = nonce;
    b.authenticationContext = authenticationContext;
    b.resource = resource;
    b.dpopJkt = dpopJkt;
    b.actor = actor;
    return b;
  }

  /**
   * Builds an {@link AuthorizationCode}.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public static final class Builder<TClient extends Client, TUser extends User> {
    private final Secret code;
    private final Instant expiresAt;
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

    private Builder(Secret code, Instant expiresAt, TClient client, TUser user) {
      this.code = code;
      this.expiresAt = expiresAt;
      this.client = client;
      this.user = user;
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
     * Sets the scope that was authorized.
     *
     * @param value the value, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> scope(@Nullable Scope value) {
      this.scope = value;
      return this;
    }

    /**
     * Sets the redirect URI of the authorization request.
     *
     * @param value the value, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> redirectUri(@Nullable String value) {
      this.redirectUri = value;
      return this;
    }

    /**
     * Sets the PKCE code challenge.
     *
     * @param value the value, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> challenge(@Nullable String value) {
      this.challenge = value;
      return this;
    }

    /**
     * Sets the PKCE challenge method, {@code S256} or {@code plain}.
     *
     * @param value the value, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> challengeMethod(@Nullable String value) {
      this.challengeMethod = value;
      return this;
    }

    /**
     * Sets the OpenID Connect nonce, echoed into the ID token.
     *
     * @param value the value, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> nonce(@Nullable String value) {
      this.nonce = value;
      return this;
    }

    /**
     * Sets the authentication event captured at issuance.
     *
     * @param value the value, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> authenticationContext(@Nullable AuthenticationContext value) {
      this.authenticationContext = value;
      return this;
    }

    /**
     * Sets the exact resource URI (RFC 8707) the request named and the resource policy accepted.
     *
     * @param value the value, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> resource(@Nullable String value) {
      this.resource = value;
      return this;
    }

    /**
     * Sets the RFC 8693 actor acting for the user.
     *
     * @param value the value, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> actor(@Nullable ActorClaim value) {
      this.actor = value;
      return this;
    }

    /**
     * Builds the code.
     *
     * @return the code
     */
    public AuthorizationCode<TClient, TUser> build() {
      return new AuthorizationCode<>(
          code,
          expiresAt,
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
