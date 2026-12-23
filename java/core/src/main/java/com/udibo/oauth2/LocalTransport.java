package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import java.net.URI;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/** The transport {@link AuthorizationServer#localTransport()} answers. */
final class LocalTransport implements HttpTransport {
  private final AuthorizationServer<?, ?, ?> server;

  LocalTransport(AuthorizationServer<?, ?, ?> server) {
    this.server = server;
  }

  private static String origin(URI uri) {
    String scheme = String.valueOf(uri.getScheme()).toLowerCase(Locale.ROOT);
    String host = String.valueOf(uri.getHost()).toLowerCase(Locale.ROOT);
    int port = uri.getPort();
    boolean defaultPort =
        port == -1
            || (scheme.equals("http") && port == 80)
            || (scheme.equals("https") && port == 443);
    return scheme + "://" + host + (defaultPort ? "" : ":" + port);
  }

  private static @Nullable String pathOn(@Nullable String endpoint, String origin) {
    if (endpoint == null) {
      return null;
    }
    URI uri = URI.create(endpoint);
    return origin(uri).equals(origin) ? uri.getRawPath() : null;
  }

  @Override
  public HttpResponse send(HttpRequest request, HttpLimits limits) throws Exception {
    URI uri = request.uri();
    String origin = origin(uri);
    String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
    String method = request.method().toUpperCase(Locale.ROOT);
    Map<AuthorizationServerEndpoint, String> endpoints = server.resolveEndpoints(request);
    Set<String> served = new LinkedHashSet<>();
    for (String endpoint : endpoints.values()) {
      served.add(origin(URI.create(endpoint)));
    }
    if (!served.isEmpty() && !served.contains(origin)) {
      throw new IllegalStateException(
          "localTransport: "
              + origin
              + " is not an origin this authorization server serves ("
              + String.join(", ", served)
              + "). Point the client at the server's issuer.");
    }
    HttpResponse response = dispatch(request, method, path, origin, endpoints);
    if (response.bodyLength() > limits.maxResponseBytes()) {
      throw new HttpTransportException(
          HttpTransportException.Kind.RESPONSE_TOO_LARGE,
          "the response body is larger than " + limits.maxResponseBytes() + " bytes");
    }
    return response;
  }

  private HttpResponse dispatch(
      HttpRequest request,
      String method,
      String path,
      String origin,
      Map<AuthorizationServerEndpoint, String> endpoints)
      throws Exception {
    for (Map.Entry<AuthorizationServerEndpoint, String> entry : endpoints.entrySet()) {
      AuthorizationServerEndpoint endpoint = entry.getKey();
      if (!endpoint.methods().contains(method) || !path.equals(pathOn(entry.getValue(), origin))) {
        continue;
      }
      switch (endpoint) {
        case TOKEN -> {
          return server.handleTokenRequest(request);
        }
        case REVOCATION -> {
          return server.handleRevocationRequest(request);
        }
        case INTROSPECTION -> {
          return server.handleIntrospectionRequest(request);
        }
        case DEVICE_AUTHORIZATION -> {
          return server.handleDeviceAuthorizationRequest(request);
        }
        case JWKS -> {
          return server.handleJwksRequest(request);
        }
        case USERINFO -> {
          return server.handleUserInfoRequest(request);
        }
        default -> {
          // The authorization and end-session endpoints are refused below.
        }
      }
    }
    if (method.equals("GET") && path.equals(AuthorizationServerEndpoint.METADATA.path())) {
      return server.handleMetadataRequest(request);
    }
    if (method.equals("GET") && path.equals(AuthorizationServerEndpoint.OIDC_METADATA.path())) {
      return server.handleOidcMetadataRequest(request);
    }
    if (path.equals(pathOn(endpoints.get(AuthorizationServerEndpoint.END_SESSION), origin))) {
      throw new IllegalStateException(
          "localTransport cannot dispatch the end-session endpoint ("
              + method
              + " "
              + path
              + "). RP-initiated logout needs an endSession callback this transport has no"
              + " access to, and in real flows it is a browser navigation, not a client call."
              + " Call server.handleEndSessionRequest(request) directly.");
    }
    if (path.equals(pathOn(endpoints.get(AuthorizationServerEndpoint.AUTHORIZATION), origin))) {
      throw new IllegalStateException(
          "localTransport cannot dispatch the authorization endpoint ("
              + method
              + " "
              + path
              + "). /authorize needs a UserAuthenticator (and optional ConsentHandler) this"
              + " transport has no access to, and in real flows it is a browser navigation, not a"
              + " client call. Call server.handleAuthorizeRequest(request, authenticator,"
              + " consent) directly, or the testing kit's MemoryAuthorizationServer.authorize.");
    }
    throw new IllegalStateException(
        "localTransport: no handler for "
            + method
            + " "
            + path
            + ". Configure the authorization server with explicit endpoint URLs and point your"
            + " client at the matching paths.");
  }
}
