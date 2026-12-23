package com.udibo.oauth2.servlet;

import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.bff.BffProxy;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * A Jakarta Servlet that forwards every request it is mapped to through a {@link BffProxy}, such as
 * one from {@code bff.proxy(target, options)} mapped to {@code /api/*}.
 *
 * <p>The proxy sees the request's full path, the context path included, so its {@code stripPrefix}
 * names the mount as the browser sees it (the context path plus the mapping). The body is read up
 * to {@code maxRequestBytes}; a larger one answers {@code 413} without reaching the upstream.
 */
@SuppressWarnings("exports") // jakarta.servlet is provided by the container.
public final class BffProxyServlet extends HttpServlet {
  private static final long serialVersionUID = 1L;

  /** The largest request body forwarded when none is set: 1 MiB. */
  public static final int DEFAULT_MAX_REQUEST_BYTES = 1 << 20;

  private static final byte[] TOO_LARGE =
      "{\"error\":\"invalid_request\",\"error_description\":\"request body too large\"}"
          .getBytes(StandardCharsets.UTF_8);

  /** The proxy; a servlet is never serialized with its application. */
  private final transient BffProxy proxy;

  /** The largest request body forwarded. */
  private final int maxRequestBytes;

  /**
   * Forwards through {@code proxy}, with bodies of up to {@link #DEFAULT_MAX_REQUEST_BYTES}.
   *
   * @param proxy the proxy
   */
  public BffProxyServlet(BffProxy proxy) {
    this(proxy, DEFAULT_MAX_REQUEST_BYTES);
  }

  /**
   * Forwards through {@code proxy}, with bodies of up to {@code maxRequestBytes}.
   *
   * @param proxy the proxy
   * @param maxRequestBytes the largest request body forwarded; zero or more
   */
  public BffProxyServlet(BffProxy proxy, int maxRequestBytes) {
    this.proxy = Objects.requireNonNull(proxy, "proxy");
    if (maxRequestBytes < 0) {
      throw new IllegalArgumentException("maxRequestBytes must not be negative");
    }
    this.maxRequestBytes = maxRequestBytes;
  }

  @Override
  protected void service(HttpServletRequest request, HttpServletResponse response)
      throws IOException {
    HttpResponse answer;
    try {
      HttpRequest call = ServletExchange.request(request, maxRequestBytes);
      if (call.bodyLength() > maxRequestBytes) {
        answer =
            HttpResponse.of(
                413,
                HttpHeaders.of("content-type", "application/json", "cache-control", "no-store"),
                TOO_LARGE);
      } else {
        answer = proxy.handle(call);
      }
    } catch (OAuth2Exception e) {
      ServletExchange.write(e, response, ErrorFormat.OAUTH2);
      return;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new InterruptedIOException("interrupted");
    }
    ServletExchange.write(answer, response, request.getMethod().equals("HEAD"));
  }
}
