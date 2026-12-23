package com.udibo.oauth2.examples.ownauth;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Function;
import org.jspecify.annotations.Nullable;

/**
 * The example's settings, read once from the environment and checked up front so a typo fails at
 * startup rather than on the first request. Every variable is optional.
 *
 * @param host the interface to bind ({@code HOST}, an IP address); loopback by default
 * @param port the port to listen on ({@code PORT}); {@code 0} picks a free one; 8001 by default
 * @param publicUrl this app's public origin, also the OAuth 2.0 issuer ({@code PUBLIC_URL}); {@code
 *     http://127.0.0.1:{PORT}} by default
 * @param apiServiceOrigin the {@code api-service} example's origin, whose redirect URI is
 *     registered ({@code API_SERVICE_ORIGIN})
 * @param externalAppOrigin the {@code app-with-external-auth} example's origin, likewise ({@code
 *     EXTERNAL_APP_ORIGIN})
 */
public record OwnAuthConfig(
    String host, int port, String publicUrl, String apiServiceOrigin, String externalAppOrigin) {
  /**
   * Reads the settings.
   *
   * @param env looks up an environment variable, {@code null} when unset
   * @return the settings
   * @throws IllegalArgumentException naming every malformed variable
   */
  public static OwnAuthConfig fromEnv(Function<String, @Nullable String> env) {
    List<String> problems = new ArrayList<>();
    int port = 8001;
    String rawPort = read(env, "PORT");
    if (rawPort != null) {
      try {
        port = Integer.parseInt(rawPort.trim());
        if (port < 0 || port > 65535) {
          throw new NumberFormatException(rawPort);
        }
      } catch (NumberFormatException e) {
        problems.add("PORT must be an integer from 0 to 65535");
        port = 8001;
      }
    }
    String host = read(env, "HOST");
    if (host == null) {
      host = "127.0.0.1";
    } else if (!host.trim().matches("[0-9.]+|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")) {
      problems.add("HOST must be an IP address");
      host = "127.0.0.1";
    }
    String publicUrl = origin(env, "PUBLIC_URL", "http://127.0.0.1:" + port, problems);
    String api = origin(env, "API_SERVICE_ORIGIN", "http://127.0.0.1:8002", problems);
    String external = origin(env, "EXTERNAL_APP_ORIGIN", "http://127.0.0.1:8003", problems);
    if (!problems.isEmpty()) {
      throw new IllegalArgumentException("Invalid configuration: " + String.join("; ", problems));
    }
    return new OwnAuthConfig(host.trim(), port, publicUrl, api, external);
  }

  private static @Nullable String read(Function<String, @Nullable String> env, String name) {
    String value = env.apply(name);
    return value == null || value.isBlank() ? null : value;
  }

  private static String origin(
      Function<String, @Nullable String> env, String name, String fallback, List<String> problems) {
    String raw = read(env, name);
    if (raw == null) {
      return fallback;
    }
    try {
      URI uri = new URI(raw.trim());
      String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
      if ((scheme.equals("http") || scheme.equals("https")) && uri.getHost() != null) {
        return scheme
            + "://"
            + uri.getHost().toLowerCase(Locale.ROOT)
            + (uri.getPort() < 0 ? "" : ":" + uri.getPort());
      }
    } catch (java.net.URISyntaxException e) {
      // Reported below.
    }
    problems.add(name + " must be an http(s) URL");
    return fallback;
  }
}
