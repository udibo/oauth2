package com.udibo.oauth2.examples.externalauth;

import com.udibo.oauth2.Secret;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Function;
import org.jspecify.annotations.Nullable;

/**
 * The example's settings, read once from the environment and checked up front, reporting every
 * malformed variable at once. Every variable is optional; the defaults pair this app with the local
 * {@code app-with-own-auth} and {@code api-service} examples.
 *
 * @param host the interface to bind ({@code HOST}, an IP address); loopback by default
 * @param port the port to listen on ({@code PORT}); {@code 0} picks a free one; 8003 by default
 * @param publicUrl this app's origin ({@code PUBLIC_URL}); {@code ${PUBLIC_URL}/auth/callback} is
 *     the redirect URI
 * @param idpBaseUrl the identity provider's origin and issuer ({@code IDP_BASE_URL})
 * @param idpClientId the client this app is registered as ({@code IDP_CLIENT_ID})
 * @param idpClientSecret the secret for {@code idpClientId} ({@code IDP_CLIENT_SECRET})
 * @param apiServiceUrl the separate API that {@code /remote-api/*} forwards to ({@code
 *     API_SERVICE_URL})
 */
public record ExternalAuthConfig(
    String host,
    int port,
    String publicUrl,
    String idpBaseUrl,
    String idpClientId,
    Secret idpClientSecret,
    String apiServiceUrl) {
  /**
   * Reads the settings.
   *
   * @param env looks up an environment variable, {@code null} when unset
   * @return the settings
   * @throws IllegalArgumentException naming every malformed variable, one per line
   */
  public static ExternalAuthConfig fromEnv(Function<String, @Nullable String> env) {
    List<String> problems = new ArrayList<>();
    int port = 8003;
    String rawPort = read(env, "PORT");
    if (rawPort != null) {
      try {
        port = Integer.parseInt(rawPort.trim());
        if (port < 0 || port > 65535) {
          throw new NumberFormatException(rawPort);
        }
      } catch (NumberFormatException e) {
        problems.add("PORT must be an integer from 0 to 65535");
        port = 8003;
      }
    }
    String host = read(env, "HOST");
    if (host == null) {
      host = "127.0.0.1";
    } else if (!host.trim().matches("[0-9.]+|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")) {
      problems.add("HOST must be an IP address");
      host = "127.0.0.1";
    }
    String publicUrl = url(env, "PUBLIC_URL", "http://127.0.0.1:" + port, true, problems);
    String idp = url(env, "IDP_BASE_URL", "http://127.0.0.1:8001", true, problems);
    String api = url(env, "API_SERVICE_URL", "http://127.0.0.1:8002/api", false, problems);
    String clientId = read(env, "IDP_CLIENT_ID");
    String clientSecret = read(env, "IDP_CLIENT_SECRET");
    if (!problems.isEmpty()) {
      throw new IllegalArgumentException("Invalid configuration:\n" + String.join("\n", problems));
    }
    return new ExternalAuthConfig(
        host.trim(),
        port,
        publicUrl,
        idp,
        clientId == null ? "spa" : clientId.trim(),
        Secret.of(clientSecret == null ? "spa-secret" : clientSecret),
        api);
  }

  private static @Nullable String read(Function<String, @Nullable String> env, String name) {
    String value = env.apply(name);
    return value == null || value.isBlank() ? null : value;
  }

  /** An http(s) URL, reduced to its origin or with a trailing slash trimmed. */
  private static String url(
      Function<String, @Nullable String> env,
      String name,
      String fallback,
      boolean originOnly,
      List<String> problems) {
    String raw = read(env, name);
    if (raw == null) {
      return fallback;
    }
    try {
      URI uri = new URI(raw.trim());
      String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
      if ((scheme.equals("http") || scheme.equals("https")) && uri.getHost() != null) {
        String origin =
            scheme
                + "://"
                + uri.getHost().toLowerCase(Locale.ROOT)
                + (uri.getPort() < 0 ? "" : ":" + uri.getPort());
        if (originOnly) {
          return origin;
        }
        String path = uri.getRawPath() == null ? "" : uri.getRawPath();
        while (path.endsWith("/")) {
          path = path.substring(0, path.length() - 1);
        }
        return origin + path;
      }
    } catch (URISyntaxException e) {
      // Reported below.
    }
    problems.add(name + " must be an http(s) URL");
    return fallback;
  }
}
