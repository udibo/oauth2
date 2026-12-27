package com.udibo.oauth2;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * An access token and what it grants, as a {@link TokenReader} or a token store reports it.
 *
 * @param accessToken the access token
 * @param accessTokenExpiresAt when it expires, or {@code null} when it does not by time
 * @param client the client it was issued to
 * @param user the user it was issued for, or {@code null} for a client's own token
 * @param resource the resource it was issued for (RFC 8707), or {@code null}
 * @param scope the granted scope, or {@code null} when the token names none
 * @param claims the token's other claims (a JWT's payload, an introspection response), unmodifiable
 * @param code the authorization code it was exchanged for, or {@code null}
 * @param codeVerifierHash the hash of the PKCE verifier that redeemed the code, or {@code null}
 * @param nonce the OpenID Connect nonce of the request, or {@code null}
 * @param authenticationContext how the user authenticated, or {@code null}
 * @param actor who acts for the subject (RFC 8693), or {@code null}
 * @param exchangedFrom the hex SHA-256 of the access token this one was exchanged from, or {@code
 *     null}
 * @param confirmation the key the token is bound to (DPoP), or {@code null} for a bearer token
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public record Token<TClient extends Client, TUser extends User>(
    Secret accessToken,
    @Nullable Instant accessTokenExpiresAt,
    TClient client,
    @Nullable TUser user,
    @Nullable String resource,
    @Nullable Scope scope,
    Map<String, @Nullable Object> claims,
    @Nullable Secret code,
    @Nullable String codeVerifierHash,
    @Nullable String nonce,
    @Nullable AuthenticationContext authenticationContext,
    @Nullable ActorClaim actor,
    @Nullable String exchangedFrom,
    @Nullable TokenConfirmation confirmation) {

  /** Copies {@code claims}. */
  public Token {
    claims = java.util.Collections.unmodifiableMap(new LinkedHashMap<>(claims));
  }

  /**
   * A builder for a token.
   *
   * @param accessToken the access token
   * @param client the client it was issued to
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the builder
   */
  public static <TClient extends Client, TUser extends User> Builder<TClient, TUser> builder(
      Secret accessToken, TClient client) {
    return new Builder<>(accessToken, client);
  }

  /**
   * A builder that starts from this token.
   *
   * @return the builder
   */
  public Builder<TClient, TUser> toBuilder() {
    Builder<TClient, TUser> b = new Builder<>(accessToken, client);
    b.accessTokenExpiresAt = accessTokenExpiresAt;
    b.user = user;
    b.resource = resource;
    b.scope = scope;
    b.claims = claims;
    b.code = code;
    b.codeVerifierHash = codeVerifierHash;
    b.nonce = nonce;
    b.authenticationContext = authenticationContext;
    b.actor = actor;
    b.exchangedFrom = exchangedFrom;
    b.confirmation = confirmation;
    return b;
  }

  /**
   * Builds a {@link Token}.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public static final class Builder<TClient extends Client, TUser extends User> {
    private Secret accessToken;
    private TClient client;
    private @Nullable Instant accessTokenExpiresAt;
    private @Nullable TUser user;
    private @Nullable String resource;
    private @Nullable Scope scope;
    private Map<String, @Nullable Object> claims = Map.of();
    private @Nullable Secret code;
    private @Nullable String codeVerifierHash;
    private @Nullable String nonce;
    private @Nullable AuthenticationContext authenticationContext;
    private @Nullable ActorClaim actor;
    private @Nullable String exchangedFrom;
    private @Nullable TokenConfirmation confirmation;

    private Builder(Secret accessToken, TClient client) {
      this.accessToken = accessToken;
      this.client = client;
    }

    /**
     * Sets the access token.
     *
     * @param value the access token
     * @return this builder
     */
    public Builder<TClient, TUser> accessToken(Secret value) {
      accessToken = value;
      return this;
    }

    /**
     * Sets the client.
     *
     * @param value the client
     * @return this builder
     */
    public Builder<TClient, TUser> client(TClient value) {
      client = value;
      return this;
    }

    /**
     * Sets the expiry.
     *
     * @param value the expiry, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> accessTokenExpiresAt(@Nullable Instant value) {
      accessTokenExpiresAt = value;
      return this;
    }

    /**
     * Sets the user.
     *
     * @param value the user, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> user(@Nullable TUser value) {
      user = value;
      return this;
    }

    /**
     * Sets the resource.
     *
     * @param value the resource, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> resource(@Nullable String value) {
      resource = value;
      return this;
    }

    /**
     * Sets the scope.
     *
     * @param value the scope, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> scope(@Nullable Scope value) {
      scope = value;
      return this;
    }

    /**
     * Sets the claims.
     *
     * @param value the claims
     * @return this builder
     */
    public Builder<TClient, TUser> claims(Map<String, ? extends @Nullable Object> value) {
      claims = new LinkedHashMap<>(value);
      return this;
    }

    /**
     * Sets the authorization code.
     *
     * @param value the code, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> code(@Nullable Secret value) {
      code = value;
      return this;
    }

    /**
     * Sets the PKCE verifier hash.
     *
     * @param value the hash, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> codeVerifierHash(@Nullable String value) {
      codeVerifierHash = value;
      return this;
    }

    /**
     * Sets the nonce.
     *
     * @param value the nonce, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> nonce(@Nullable String value) {
      nonce = value;
      return this;
    }

    /**
     * Sets the authentication context.
     *
     * @param value the context, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> authenticationContext(@Nullable AuthenticationContext value) {
      authenticationContext = value;
      return this;
    }

    /**
     * Sets the actor.
     *
     * @param value the actor, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> actor(@Nullable ActorClaim value) {
      actor = value;
      return this;
    }

    /**
     * Sets the parent token's hash.
     *
     * @param value the hex SHA-256 of the parent access token, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> exchangedFrom(@Nullable String value) {
      exchangedFrom = value;
      return this;
    }

    /**
     * Sets the confirmation.
     *
     * @param value the confirmation, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> confirmation(@Nullable TokenConfirmation value) {
      confirmation = value;
      return this;
    }

    /**
     * Builds the token.
     *
     * @return the token
     */
    public Token<TClient, TUser> build() {
      return new Token<>(
          accessToken,
          accessTokenExpiresAt,
          client,
          user,
          resource,
          scope,
          claims,
          code,
          codeVerifierHash,
          nonce,
          authenticationContext,
          actor,
          exchangedFrom,
          confirmation);
    }
  }
}
