package com.udibo.oauth2;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What an {@link AuthorizationServer} knows about one request: the services it and its grants use,
 * the issuer, and anything the request overrides. A server with one issuer passes one context to
 * {@link AuthorizationServer#builder(AuthorizationServerContext)}; one that serves several resolves
 * a context per request.
 *
 * {@snippet class="com.udibo.oauth2.snippets.AuthorizationServerSnippets" region="context"}
 *
 * @param services the services for this request: the server's own and its grants'
 * @param issuer the issuer identifier URL, or {@code null}; the metadata endpoint needs one, and
 *     each endpoint URL defaults to the issuer followed by the endpoint's path
 * @param scopesSupported scopes advertised in the metadata and the vocabulary requested scopes are
 *     held to, overriding the server's, even when empty; {@code null} keeps the server's
 * @param claimsSupported claim names advertised as {@code claims_supported}, overriding the
 *     server's, even when empty; {@code null} keeps the server's
 * @param endpoints endpoint URLs that replace the issuer-derived defaults
 * @param verificationUri where users verify device codes (RFC 8628 §3.2); it has no default
 * @param <TServices> the services type
 */
public record AuthorizationServerContext<TServices>(
    TServices services,
    @Nullable String issuer,
    @Nullable List<String> scopesSupported,
    @Nullable List<String> claimsSupported,
    Map<AuthorizationServerEndpoint, String> endpoints,
    @Nullable String verificationUri) {
  /** Checks the fields and copies the collections. */
  public AuthorizationServerContext {
    Objects.requireNonNull(services, "services");
    scopesSupported = scopesSupported == null ? null : List.copyOf(scopesSupported);
    claimsSupported = claimsSupported == null ? null : List.copyOf(claimsSupported);
    endpoints = Map.copyOf(endpoints);
  }

  /**
   * Starts a context with the services and nothing else.
   *
   * @param services the services
   * @param <TServices> the services type
   * @return the builder
   */
  public static <TServices> Builder<TServices> builder(TServices services) {
    return new Builder<>(services);
  }

  /**
   * The endpoint's URL for this request: the override, else the issuer followed by the endpoint's
   * path, else {@code null}.
   *
   * @param endpoint the endpoint
   * @return its URL, or {@code null} with neither an override nor an issuer
   */
  public @Nullable String endpoint(AuthorizationServerEndpoint endpoint) {
    String url = endpoints.get(endpoint);
    if (url != null) {
      return url;
    }
    return issuer == null ? null : issuer + endpoint.path();
  }

  /**
   * Builds an {@link AuthorizationServerContext}. A builder is not thread-safe.
   *
   * @param <TServices> the services type
   */
  public static final class Builder<TServices> {
    private final TServices services;
    private @Nullable String issuer;
    private @Nullable List<String> scopesSupported;
    private @Nullable List<String> claimsSupported;
    private final Map<AuthorizationServerEndpoint, String> endpoints =
        new EnumMap<>(AuthorizationServerEndpoint.class);
    private @Nullable String verificationUri;

    private Builder(TServices services) {
      this.services = Objects.requireNonNull(services, "services");
    }

    /**
     * Sets the issuer identifier URL.
     *
     * @param value the issuer
     * @return this builder
     */
    public Builder<TServices> issuer(String value) {
      this.issuer = Objects.requireNonNull(value, "issuer");
      return this;
    }

    /**
     * Sets the scopes this request advertises and holds requested scopes to.
     *
     * @param value the scopes
     * @return this builder
     */
    public Builder<TServices> scopesSupported(List<String> value) {
      this.scopesSupported = List.copyOf(value);
      return this;
    }

    /**
     * Sets the claim names this request advertises.
     *
     * @param value the claim names
     * @return this builder
     */
    public Builder<TServices> claimsSupported(List<String> value) {
      this.claimsSupported = List.copyOf(value);
      return this;
    }

    /**
     * Sets an endpoint's URL, replacing the issuer-derived default.
     *
     * @param endpoint the endpoint
     * @param url its URL
     * @return this builder
     */
    public Builder<TServices> endpoint(AuthorizationServerEndpoint endpoint, String url) {
      endpoints.put(
          Objects.requireNonNull(endpoint, "endpoint"), Objects.requireNonNull(url, "url"));
      return this;
    }

    /**
     * Sets where users verify device codes.
     *
     * @param value the verification URI
     * @return this builder
     */
    public Builder<TServices> verificationUri(String value) {
      this.verificationUri = Objects.requireNonNull(value, "verificationUri");
      return this;
    }

    /**
     * Builds the context.
     *
     * @return the context
     */
    public AuthorizationServerContext<TServices> build() {
      return new AuthorizationServerContext<>(
          services, issuer, scopesSupported, claimsSupported, endpoints, verificationUri);
    }
  }
}
