package com.udibo.oauth2.servlet;

import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.identity.IdentityRoutes;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.util.List;
import java.util.Objects;

/**
 * Serves {@link IdentityRoutes} (sign-up, sign-in, the password-reset request, the password reset
 * and email verification) on Jakarta Servlet. Map it to each of {@link #urlPatterns}, or below a
 * prefix whose paths the routes were given: it matches the servlet path plus the path info against
 * the routes' paths, answers another path with a bare {@code 404}, and reads a body up to one byte
 * past the routes' limit, so a larger one gets their {@code 413} without being buffered.
 *
 * <p>Needs {@code udibo-oauth2-identity} on the class path, which this artifact does not bring.
 */
@SuppressWarnings("exports") // jakarta.servlet is provided by the container.
public final class IdentityServlet extends HttpServlet {
  private static final long serialVersionUID = 1L;

  private final transient IdentityRoutes<?> routes;

  /** The most bytes read from a request body. */
  private final int maxBodyBytes;

  /**
   * Serves {@code routes}, reading at most {@link IdentityRoutes#DEFAULT_MAX_BODY_BYTES} of a body.
   *
   * @param routes the routes
   */
  public IdentityServlet(IdentityRoutes<?> routes) {
    this(routes, IdentityRoutes.DEFAULT_MAX_BODY_BYTES);
  }

  /**
   * Serves {@code routes}, reading at most {@code maxBodyBytes} of a body: pass the limit the
   * routes were built with.
   *
   * @param routes the routes
   * @param maxBodyBytes the routes' body limit
   */
  public IdentityServlet(IdentityRoutes<?> routes, int maxBodyBytes) {
    this.routes = Objects.requireNonNull(routes, "routes");
    if (maxBodyBytes < 1) {
      throw new IllegalArgumentException("maxBodyBytes must be positive");
    }
    this.maxBodyBytes = maxBodyBytes;
  }

  /**
   * The paths {@code routes} serves, for mapping the servlet to each of them.
   *
   * @param routes the routes
   * @return the paths, such as {@code /signin}
   */
  public static List<String> urlPatterns(IdentityRoutes<?> routes) {
    return routes.servedPaths();
  }

  @Override
  protected void service(HttpServletRequest request, HttpServletResponse response)
      throws IOException, ServletException {
    String pathInfo = request.getPathInfo();
    String path = request.getServletPath() + (pathInfo == null ? "" : pathInfo);
    HttpResponse answer;
    try {
      HttpRequest call = ServletExchange.request(request, maxBodyBytes);
      answer = routes.handle(path, call);
    } catch (OAuth2Exception e) {
      ServletExchange.write(e, response, ErrorFormat.OAUTH2);
      return;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new InterruptedIOException("interrupted");
    } catch (IOException | RuntimeException e) {
      throw e;
    } catch (Exception e) {
      throw new ServletException(e);
    }
    ServletExchange.write(answer, response, false);
  }
}
