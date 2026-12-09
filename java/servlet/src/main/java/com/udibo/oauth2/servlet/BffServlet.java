package com.udibo.oauth2.servlet;

import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.bff.BffPaths;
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
 * A Jakarta Servlet that serves a {@link Bff}'s routes: sign-in ({@code GET} and {@code POST}), the
 * callback ({@code GET}), logout ({@code GET} and {@code POST}), the session probe ({@code GET})
 * and, when the BFF has back-channel logout, its receiver ({@code POST}).
 *
 * <p>The routes are {@link Bff#paths()}, matched against the path inside the web application (the
 * servlet path plus the path info), so map the servlet to {@code /*} or to {@link #urlPatterns}.
 * {@code HEAD} is served as {@code GET} without a body; a route asked with a method it does not
 * serve answers {@code 405} with an {@code Allow} header; any other path is a bare {@code 404}.
 * Only the back-channel receiver reads a body, up to one byte past {@link
 * Bff#backchannelMaxBodyBytes()}, so a larger one is refused without being buffered.
 */
@SuppressWarnings("exports") // jakarta.servlet is provided by the container.
public final class BffServlet extends HttpServlet {
  private static final long serialVersionUID = 1L;

  private enum Route {
    LOGIN,
    CALLBACK,
    LOGOUT,
    SESSION,
    BACKCHANNEL;

    List<String> methods() {
      return switch (this) {
        case LOGIN, LOGOUT -> List.of("GET", "POST");
        case CALLBACK, SESSION -> List.of("GET");
        case BACKCHANNEL -> List.of("POST");
      };
    }
  }

  /** The BFF; a servlet is never serialized with its application. */
  private final transient Bff bff;

  /**
   * Serves {@code bff}.
   *
   * @param bff the BFF
   */
  public BffServlet(Bff bff) {
    this.bff = Objects.requireNonNull(bff, "bff");
  }

  /**
   * The paths {@code bff} serves, for mapping the servlet to each of them.
   *
   * @param bff the BFF
   * @return the paths, such as {@code /auth/login}
   */
  public static List<String> urlPatterns(Bff bff) {
    BffPaths paths = bff.paths();
    List<String> patterns = new ArrayList<>();
    patterns.add(paths.login());
    patterns.add(paths.callback());
    patterns.add(paths.logout());
    patterns.add(paths.session());
    if (bff.hasBackchannelLogout()) {
      patterns.add(paths.backchannel());
    }
    return List.copyOf(patterns);
  }

  private @Nullable Route route(String path) {
    BffPaths paths = bff.paths();
    if (path.equals(paths.login())) {
      return Route.LOGIN;
    }
    if (path.equals(paths.callback())) {
      return Route.CALLBACK;
    }
    if (path.equals(paths.logout())) {
      return Route.LOGOUT;
    }
    if (path.equals(paths.session())) {
      return Route.SESSION;
    }
    if (bff.hasBackchannelLogout() && path.equals(paths.backchannel())) {
      return Route.BACKCHANNEL;
    }
    return null;
  }

  @Override
  protected void service(HttpServletRequest request, HttpServletResponse response)
      throws IOException {
    String pathInfo = request.getPathInfo();
    String path = request.getServletPath() + (pathInfo == null ? "" : pathInfo);
    Route route = route(path);
    if (route == null) {
      response.setStatus(404);
      return;
    }
    boolean head = request.getMethod().equals("HEAD");
    String method = head ? "GET" : request.getMethod();
    if (!route.methods().contains(method)) {
      List<String> allow = new ArrayList<>(route.methods());
      if (allow.contains("GET")) {
        allow.add("HEAD");
      }
      response.setStatus(405);
      response.setHeader("Allow", String.join(", ", allow));
      return;
    }
    HttpResponse answer;
    try {
      HttpRequest call =
          route == Route.BACKCHANNEL
              ? ServletExchange.request(request, bff.backchannelMaxBodyBytes().orElse(0))
              : ServletExchange.request(request, false, 0);
      if (head) {
        call = HttpRequest.builder("GET", call.uri()).headers(call.headers()).build();
      }
      answer =
          switch (route) {
            case LOGIN -> bff.handleLogin(call);
            case CALLBACK -> bff.handleCallback(call);
            case LOGOUT -> bff.handleLogout(call);
            case SESSION -> bff.handleSession(call);
            case BACKCHANNEL -> bff.handleBackchannel(call);
          };
    } catch (OAuth2Exception e) {
      ServletExchange.write(e, response, ErrorFormat.OAUTH2);
      return;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new InterruptedIOException("interrupted");
    }
    ServletExchange.write(answer, response, head);
  }
}
