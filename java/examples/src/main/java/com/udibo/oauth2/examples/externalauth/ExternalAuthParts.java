package com.udibo.oauth2.examples.externalauth;

import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.IntrospectionTokenReader;
import com.udibo.oauth2.TokenReader;
import com.udibo.oauth2.http.HttpTransport;
import org.jspecify.annotations.Nullable;

/**
 * The two parts that reach the network after sign-in: the token reader the resource server checks
 * tokens with, and the transport {@code /remote-api/*} forwards through. Tests pass stubs here.
 *
 * @param tokens checks each access token
 * @param proxyTransport the transport for the proxied API, or {@code null} for the BFF proxy's
 *     default
 */
public record ExternalAuthParts(
    TokenReader<ExternalClient, ExternalUser> tokens, @Nullable HttpTransport proxyTransport) {
  /**
   * Introspects each token at the identity provider (RFC 7662), as the client this app is
   * registered as, and forwards {@code /remote-api/*} over the BFF proxy's default transport.
   *
   * @param config the settings
   * @return the parts
   */
  public static ExternalAuthParts network(ExternalAuthConfig config) {
    String idp = config.idpBaseUrl();
    DirectClient introspector =
        DirectClient.builder(config.idpClientId())
            .issuer(idp)
            .clientSecret(config.idpClientSecret())
            .endpoint("introspection_endpoint", idp + "/oauth2/introspect")
            // The local identity provider runs on loopback over HTTP; drop both in production.
            .allowLoopbackHttp(true)
            .allowPrivateNetwork(true)
            .build();
    TokenReader<ExternalClient, ExternalUser> tokens =
        IntrospectionTokenReader.<ExternalClient, ExternalUser>builder(introspector)
            .client(claims ->
                new ExternalClient(claims.get("client_id") instanceof String id ? id : ""))
            .user(claims ->
                claims.get("sub") instanceof String sub
                    ? new ExternalUser(
                        sub, claims.get("username") instanceof String name ? name : null)
                    : null)
            .build();
    return new ExternalAuthParts(tokens, null);
  }
}
