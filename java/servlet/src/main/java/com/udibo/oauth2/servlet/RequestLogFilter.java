package com.udibo.oauth2.servlet;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * Logs each request as one line, written once the response is ready, without any query values:
 * {@code --> GET /auth/callback?code=[redacted]&state=[redacted] 302 3ms}. Map it in front of the
 * authentication routes so OAuth callback codes and state stay out of logs. It logs the method, the
 * redacted target, the response status and the elapsed milliseconds, never headers or bodies; paths
 * and parameter names stay visible, so they must hold no secrets. A request whose chain throws is
 * still logged, as {@code 500}.
 *
 * <p>TypeScript folds an application's in-process requests into the outer line; a servlet container
 * dispatches forwards and includes, which this filter (mapped for {@code REQUEST} dispatches, the
 * default) does not see, so each line is one client request.
 */
@SuppressWarnings("exports") // jakarta.servlet is provided by the container.
public final class RequestLogFilter implements Filter {
  private static final System.Logger LOGGER = System.getLogger(RequestLogFilter.class.getName());

  private final Consumer<String> print;

  /** Logs each line through {@link System.Logger} at {@code INFO}. */
  public RequestLogFilter() {
    this(line -> LOGGER.log(System.Logger.Level.INFO, line));
  }

  /**
   * Hands each line to {@code print}.
   *
   * @param print receives each line
   */
  public RequestLogFilter(Consumer<String> print) {
    this.print = Objects.requireNonNull(print, "print");
  }

  /**
   * The request target with every query value replaced by {@code [redacted]}, as the WHATWG URL
   * parser reads it: the path (spaces, quotes, angle brackets, braces, backticks, controls and
   * non-ASCII percent-encoded), then each parameter name (repeats included, in order) decoded as
   * {@code URLSearchParams} does and re-encoded as JavaScript's {@code encodeURIComponent} does.
   * The origin and fragment are dropped.
   *
   * @param url an absolute request URL
   * @return the path followed by the redacted query, if any
   * @throws IllegalArgumentException when {@code url} has no {@code scheme://} prefix
   */
  public static String redactedRequestTarget(String url) {
    int schemeEnd = url.indexOf("://");
    if (schemeEnd <= 0 || !SCHEME.matcher(url.substring(0, schemeEnd)).matches()) {
      throw new IllegalArgumentException("not a valid URL");
    }
    String rest = url.substring(schemeEnd + 3);
    int hash = rest.indexOf('#');
    if (hash >= 0) {
      rest = rest.substring(0, hash);
    }
    int question = rest.indexOf('?');
    String beforeQuery = question < 0 ? rest : rest.substring(0, question);
    int slash = beforeQuery.indexOf('/');
    String path = slash < 0 ? "/" : encodePath(beforeQuery.substring(slash));
    StringBuilder out = new StringBuilder(path);
    if (question < 0) {
      return out.toString();
    }
    char separator = '?';
    for (String field : rest.substring(question + 1).split("&", -1)) {
      if (field.isEmpty()) {
        continue;
      }
      int eq = field.indexOf('=');
      String raw = eq < 0 ? field : field.substring(0, eq);
      out.append(separator).append(encodeComponent(formDecode(raw))).append("=[redacted]");
      separator = '&';
    }
    return out.toString();
  }

  private static final Pattern SCHEME = Pattern.compile("[A-Za-z][A-Za-z0-9+.-]*");

  private static String encodePath(String path) {
    StringBuilder out = new StringBuilder(path.length());
    for (byte b : path.getBytes(StandardCharsets.UTF_8)) {
      int c = b & 0xff;
      if (c <= 0x20 || c >= 0x7f || "\"<>`{}".indexOf(c) >= 0) {
        out.append('%').append(HEX[c >> 4]).append(HEX[c & 0xf]);
      } else {
        out.append((char) c);
      }
    }
    return out.toString();
  }

  private static final char[] HEX = "0123456789ABCDEF".toCharArray();

  private static String formDecode(String raw) {
    byte[] bytes = raw.replace('+', ' ').getBytes(StandardCharsets.UTF_8);
    ByteArrayOutputStream out = new ByteArrayOutputStream(bytes.length);
    for (int i = 0; i < bytes.length; i++) {
      int high = i + 2 < bytes.length ? Character.digit(bytes[i + 1], 16) : -1;
      int low = i + 2 < bytes.length ? Character.digit(bytes[i + 2], 16) : -1;
      if (bytes[i] == '%' && high >= 0 && low >= 0) {
        out.write(high << 4 | low);
        i += 2;
      } else {
        out.write(bytes[i]);
      }
    }
    return out.toString(StandardCharsets.UTF_8);
  }

  private static String encodeComponent(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8)
        .replace("+", "%20")
        .replace("%21", "!")
        .replace("%27", "'")
        .replace("%28", "(")
        .replace("%29", ")")
        .replace("%7E", "~");
  }

  @Override
  public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
      throws IOException, ServletException {
    if (!(request instanceof HttpServletRequest http)
        || !(response instanceof HttpServletResponse answer)) {
      chain.doFilter(request, response);
      return;
    }
    long started = System.nanoTime();
    int status = 500;
    try {
      chain.doFilter(request, response);
      status = answer.getStatus();
    } finally {
      StringBuffer url = http.getRequestURL();
      String query = http.getQueryString();
      if (query != null) {
        url.append('?').append(query);
      }
      String target;
      try {
        target = redactedRequestTarget(url.toString());
      } catch (IllegalArgumentException e) {
        target = "[invalid]";
      }
      long millis = Math.round((System.nanoTime() - started) / 1_000_000.0);
      print.accept("--> " + http.getMethod() + " " + target + " " + status + " " + millis + "ms");
    }
  }
}
