package com.udibo.oauth2.examples.apiservice;

import com.udibo.oauth2.Secret;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.function.Function;
import org.jspecify.annotations.Nullable;

/**
 * The example's settings, read from the environment; every variable is optional.
 *
 * @param host the interface to bind ({@code HOST}, an IP address)
 * @param port the port to listen on ({@code PORT})
 * @param authServerUrl the authorization server's issuer ({@code AUTH_SERVER_URL})
 * @param clientId the client this service introspects tokens as ({@code CLIENT_ID})
 * @param clientSecret the secret for {@code clientId} ({@code CLIENT_SECRET}); empty is refused
 */
public record ApiServiceConfig(
    String host, int port, String authServerUrl, String clientId, Secret clientSecret) {

  /**
   * Reads the settings.
   *
   * @param env looks up an environment variable, {@code null} when unset
   * @return the settings
   * @throws IllegalArgumentException when a variable is malformed
   */
  public static ApiServiceConfig fromEnv(Function<String, @Nullable String> env) {
    int port;
    try {
      port = Integer.parseInt(read(env, "PORT", "8002"));
    } catch (NumberFormatException e) {
      throw new IllegalArgumentException("PORT must be a port number", e);
    }
    if (port < 0 || port > 65535) {
      throw new IllegalArgumentException("PORT must be a port number");
    }
    String host = read(env, "HOST", "127.0.0.1");
    if (!isIpAddress(host)) {
      throw new IllegalArgumentException("HOST must be an IP address");
    }
    String issuer = read(env, "AUTH_SERVER_URL", "http://127.0.0.1:9000");
    URI uri;
    try {
      uri = URI.create(issuer);
    } catch (IllegalArgumentException e) {
      throw new IllegalArgumentException("AUTH_SERVER_URL must be an absolute URL", e);
    }
    if (!uri.isAbsolute() || uri.getHost() == null) {
      throw new IllegalArgumentException("AUTH_SERVER_URL must be an absolute URL");
    }
    String secret = read(env, "CLIENT_SECRET", "api-service-secret");
    if (secret.isEmpty()) {
      throw new IllegalArgumentException("CLIENT_SECRET must be a non-empty secret");
    }
    return new ApiServiceConfig(
        host, port, issuer, read(env, "CLIENT_ID", "api-service"), Secret.of(secret));
  }

  private static String read(Function<String, @Nullable String> env, String name, String fallback) {
    String value = env.apply(name);
    return value == null ? fallback : value;
  }

  private static boolean isIpAddress(String host) {
    // A literal only: InetAddress resolves names, and HOST must not trigger a lookup.
    if (!host.matches("[0-9.]+|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")) {
      return false;
    }
    try {
      InetAddress.getByName(host);
      return true;
    } catch (UnknownHostException e) {
      return false;
    }
  }
}
