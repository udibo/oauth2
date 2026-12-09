package com.udibo.oauth2.servlet;

import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerEndpoint;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ConsentHandler;
import com.udibo.oauth2.GrantServices;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.User;
import com.udibo.oauth2.UserAuthenticator;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A Jakarta Servlet that serves an {@link AuthorizationServer}'s endpoints at their default paths:
 * {@code /authorize}, {@code /token}, {@code /revoke}, {@code /introspect}, {@code
 * /device_authorization}, {@code /jwks}, {@code /userinfo}, {@code /end_session} and the two
 * metadata documents.
 *
 * <p>Map it to {@code /*} below a prefix (such as {@code /oauth2/*}), where the path after the
 * prefix names the endpoint, or to each path in {@link #urlPatterns()}. The advertised URLs match
 * the mapping only when the issuer (or the context's endpoint overrides) points at it. A request
 * for one of these paths with a method its endpoint does not serve answers {@code 405} with an
 * {@code Allow} header; {@code HEAD} is served as {@code GET} without a body; any other path is a
 * bare {@code 404}.
 *
 * <p>The body is read up to one byte past {@link AuthorizationServer#maxBodyBytes()}, so a larger
 * one is refused as the server refuses it (a 413 {@code invalid_request}) without being buffered.
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 * @param <S> the services type
 */
@SuppressWarnings("exports") // jakarta.servlet is provided by the container.
public final class AuthorizationServerServlet<
        C extends Client, U extends User, S extends GrantServices<C, U>>
    extends HttpServlet {
  private static final long serialVersionUID = 1L;

  /** The server; a servlet is never serialized with its application. */
  private final transient AuthorizationServer<C, U, S> server;

  /** Authenticates the user at the authorization endpoint. */
  private final transient UserAuthenticator<C, U> authenticateUser;

  /** Asks for consent, or {@code null} to treat every request as consented. */
  private final transient @Nullable ConsentHandler<C, U> handleConsent;

  /**
   * Serves {@code server}.
   *
   * @param server the authorization server
   * @param authenticateUser authenticates the user at the authorization endpoint
   * @param handleConsent asks for consent, or {@code null} to treat every request as consented
   */
  public AuthorizationServerServlet(
      AuthorizationServer<C, U, S> server,
      UserAuthenticator<C, U> authenticateUser,
      @Nullable ConsentHandler<C, U> handleConsent) {
    this.server = Objects.requireNonNull(server, "server");
    this.authenticateUser = Objects.requireNonNull(authenticateUser, "authenticateUser");
    this.handleConsent = handleConsent;
  }

  /**
   * The default endpoint paths, for mapping the servlet to each of them.
   *
   * @return the paths, such as {@code /token}
   */
  public static List<String> urlPatterns() {
    List<String> paths = new ArrayList<>();
    for (AuthorizationServerEndpoint endpoint : AuthorizationServerEndpoint.values()) {
      paths.add(endpoint.path());
    }
    return List.copyOf(paths);
  }

  /**
   * The endpoint a path names.
   *
   * @param path the path below the servlet's mapping, such as {@code /token}
   * @return the endpoint, or {@code null} for another path
   */
  static @Nullable AuthorizationServerEndpoint endpoint(String path) {
    for (AuthorizationServerEndpoint endpoint : AuthorizationServerEndpoint.values()) {
      if (endpoint.path().equals(path)) {
        return endpoint;
      }
    }
    return null;
  }

  @Override
  protected void service(HttpServletRequest request, HttpServletResponse response)
      throws IOException {
    String pathInfo = request.getPathInfo();
    AuthorizationServerEndpoint endpoint =
        endpoint(pathInfo != null ? pathInfo : request.getServletPath());
    if (endpoint == null) {
      response.setStatus(404);
      return;
    }
    boolean head = request.getMethod().equals("HEAD");
    String method = head ? "GET" : request.getMethod();
    if (!endpoint.methods().contains(method)) {
      List<String> allow = new ArrayList<>(endpoint.methods());
      if (allow.contains("GET")) {
        allow.add("HEAD");
      }
      response.setStatus(405);
      response.setHeader("Allow", String.join(", ", allow));
      return;
    }
    HttpResponse answer;
    try {
      HttpRequest call = ServletExchange.request(request, server.maxBodyBytes());
      if (head) {
        call = HttpRequest.builder("GET", call.uri()).headers(call.headers()).build();
      }
      answer = handle(endpoint, call);
    } catch (OAuth2Exception e) {
      ServletExchange.write(e, response, ErrorFormat.OAUTH2);
      return;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new InterruptedIOException("interrupted");
    }
    ServletExchange.write(answer, response, head);
  }

  private HttpResponse handle(AuthorizationServerEndpoint endpoint, HttpRequest request)
      throws InterruptedException {
    return switch (endpoint) {
      case AUTHORIZATION -> server.handleAuthorizeRequest(request, authenticateUser, handleConsent);
      case TOKEN -> server.handleTokenRequest(request);
      case REVOCATION -> server.handleRevocationRequest(request);
      case INTROSPECTION -> server.handleIntrospectionRequest(request);
      case DEVICE_AUTHORIZATION -> server.handleDeviceAuthorizationRequest(request);
      case JWKS -> server.handleJwksRequest(request);
      case USERINFO -> server.handleUserInfoRequest(request);
      case END_SESSION -> server.handleEndSessionRequest(request);
      case METADATA -> server.handleMetadataRequest(request);
      case OIDC_METADATA -> server.handleOidcMetadataRequest(request);
    };
  }
}
