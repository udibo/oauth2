package com.udibo.oauth2;

import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * The endpoints an {@link AuthorizationServer} serves: their default paths below the issuer, the
 * HTTP methods each answers, and the metadata member that advertises the advertised ones. Mount
 * each endpoint at {@link #path()} so the URLs the metadata derives from the issuer are the ones
 * the application serves.
 */
public enum AuthorizationServerEndpoint {
  /** The authorization endpoint (RFC 6749 §3.1). */
  AUTHORIZATION("/authorize", List.of("GET", "POST"), "authorization_endpoint", false),
  /** The token endpoint (RFC 6749 §3.2). */
  TOKEN("/token", List.of("POST"), "token_endpoint", false),
  /** The token revocation endpoint (RFC 7009). */
  REVOCATION("/revoke", List.of("POST"), "revocation_endpoint", false),
  /** The token introspection endpoint (RFC 7662). */
  INTROSPECTION("/introspect", List.of("POST"), "introspection_endpoint", false),
  /**
   * The device authorization endpoint (RFC 8628). The metadata advertises its default URL only when
   * the server has a device code grant; a URL set on the context is advertised either way.
   */
  DEVICE_AUTHORIZATION(
      "/device_authorization", List.of("POST"), "device_authorization_endpoint", false),
  /** The OpenID Connect JWK Set. */
  JWKS("/jwks", List.of("GET"), "jwks_uri", true),
  /** The OpenID Connect UserInfo endpoint. */
  USERINFO("/userinfo", List.of("GET", "POST"), "userinfo_endpoint", true),
  /** The OpenID Connect RP-Initiated Logout end-session endpoint. */
  END_SESSION("/end_session", List.of("GET", "POST"), "end_session_endpoint", true),
  /** The authorization server metadata document (RFC 8414). */
  METADATA("/.well-known/oauth-authorization-server", List.of("GET"), null, false),
  /** The OpenID Provider configuration document. */
  OIDC_METADATA("/.well-known/openid-configuration", List.of("GET"), null, true);

  private final String path;

  @SuppressWarnings("ImmutableEnumChecker") // List.of is unmodifiable
  private final List<String> methods;

  private final @Nullable String metadataName;
  private final boolean oidc;

  AuthorizationServerEndpoint(
      String path, List<String> methods, @Nullable String metadataName, boolean oidc) {
    this.path = path;
    this.methods = methods;
    this.metadataName = metadataName;
    this.oidc = oidc;
  }

  /**
   * The default path, appended to the issuer.
   *
   * @return the path
   */
  public String path() {
    return path;
  }

  /**
   * The HTTP methods the endpoint answers.
   *
   * @return the methods
   */
  public List<String> methods() {
    return methods;
  }

  /**
   * The metadata member that advertises the endpoint's URL, or {@code null} for the discovery
   * documents themselves.
   *
   * @return the member name, or {@code null}
   */
  public @Nullable String metadataName() {
    return metadataName;
  }

  /**
   * Whether the endpoint belongs to the OpenID Connect surface.
   *
   * @return whether it is an OpenID Connect endpoint
   */
  public boolean oidc() {
    return oidc;
  }

  /**
   * Whether the metadata advertises the endpoint's URL.
   *
   * @return whether it is advertised
   */
  public boolean advertised() {
    return metadataName != null;
  }
}
