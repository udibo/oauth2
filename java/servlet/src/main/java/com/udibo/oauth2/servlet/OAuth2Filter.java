package com.udibo.oauth2.servlet;

import com.udibo.oauth2.Authorization;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.RequireConditions;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.User;
import com.udibo.oauth2.http.HttpRequest;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * Protects the routes it is mapped to: each request is authenticated by a {@link ResourceServer},
 * and a refusal is written with its status and {@code WWW-Authenticate} challenge before the chain
 * runs. On success the verified {@link Token} and its {@link Authorization} are request attributes,
 * read with {@link #token} and {@link #authorization}.
 *
 * <p>A failure that is not a refusal, such as an unreachable JWKS endpoint or a failing replay
 * store, propagates as a {@link ServletException} so the container logs it and answers 500. A token
 * reader that reports an outage as an {@link OAuth2Exception}, as {@code IntrospectionTokenReader}
 * does with {@code temporarily_unavailable}, is written like a refusal.
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public final class OAuth2Filter<C extends Client, U extends User> implements Filter {
  /** The request attribute holding the verified {@link Token}. */
  public static final String TOKEN_ATTRIBUTE = OAuth2Filter.class.getName() + ".token";

  /** The request attribute holding the token's {@link Authorization}. */
  public static final String AUTHORIZATION_ATTRIBUTE =
      OAuth2Filter.class.getName() + ".authorization";

  /** How refusals are written. */
  public enum ErrorFormat {
    /** RFC 6749 section 5.2: {@code error}, {@code error_description} and {@code error_uri}. */
    OAUTH2,
    /** RFC 9457 Problem Details as {@code application/problem+json}. */
    PROBLEM_DETAILS
  }

  private static final String FORM = "application/x-www-form-urlencoded";

  private final ResourceServer<C, U> server;
  private final RequireConditions conditions;
  private final ErrorFormat errorFormat;
  private final boolean formBodyTokens;

  private OAuth2Filter(Builder<C, U> b) {
    this.server = b.server;
    this.conditions = b.conditions;
    this.errorFormat = b.errorFormat;
    this.formBodyTokens = b.formBodyTokens;
  }

  /**
   * A builder for a filter over {@code server}.
   *
   * @param server the resource server
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the builder
   */
  public static <C extends Client, U extends User> Builder<C, U> builder(
      ResourceServer<C, U> server) {
    return new Builder<>(server);
  }

  /**
   * The verified token of a request this filter admitted.
   *
   * @param request the request
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the token
   * @throws IllegalStateException when the request did not pass through the filter
   */
  @SuppressWarnings("unchecked")
  public static <C extends Client, U extends User> Token<C, U> token(ServletRequest request) {
    if (!(request.getAttribute(TOKEN_ATTRIBUTE) instanceof Token<?, ?> token)) {
      throw new IllegalStateException("the request was not authenticated by OAuth2Filter");
    }
    return (Token<C, U>) token;
  }

  /**
   * The authorization of a request this filter admitted.
   *
   * @param request the request
   * @return the authorization
   * @throws IllegalStateException when the request did not pass through the filter
   */
  public static Authorization authorization(ServletRequest request) {
    if (!(request.getAttribute(AUTHORIZATION_ATTRIBUTE) instanceof Authorization authorization)) {
      throw new IllegalStateException("the request was not authenticated by OAuth2Filter");
    }
    return authorization;
  }

  @Override
  public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
      throws IOException, ServletException {
    if (!(request instanceof HttpServletRequest http)
        || !(response instanceof HttpServletResponse out)) {
      throw new ServletException("OAuth2Filter needs an HTTP request and response");
    }
    Token<C, U> token;
    Authorization authorization;
    try {
      HttpRequest translated = translate(http);
      token = server.authenticate(translated, conditions);
      authorization = server.authorize(token, conditions);
    } catch (OAuth2Exception e) {
      write(e, out);
      return;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new ServletException("interrupted while authenticating", e);
    } catch (Exception e) {
      throw new ServletException("authentication failed", e);
    }
    request.setAttribute(TOKEN_ATTRIBUTE, token);
    request.setAttribute(AUTHORIZATION_ATTRIBUTE, authorization);
    chain.doFilter(request, response);
  }

  /** The request as the resource server reads it. */
  HttpRequest translate(HttpServletRequest request) {
    StringBuffer url = request.getRequestURL();
    String query = request.getQueryString();
    if (query != null) {
      url.append('?').append(query);
    }
    URI uri;
    try {
      uri = new URI(url.toString());
    } catch (java.net.URISyntaxException e) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_REQUEST, "the request URL is malformed");
    }
    HttpRequest.Builder b = HttpRequest.builder(request.getMethod(), uri);
    for (String name : Collections.list(request.getHeaderNames())) {
      for (String value : Collections.list(request.getHeaders(name))) {
        b.header(name, value);
      }
    }
    String body = formBody(request);
    if (body != null) {
      b.body(body);
    }
    return b.build();
  }

  /**
   * The form-encoded {@code access_token} of a form POST without an {@code Authorization} header,
   * read through the container's parameter parsing so the application can still read its
   * parameters. Only when enabled, and only for a declared length within the server's limit.
   */
  private @Nullable String formBody(HttpServletRequest request) {
    if (!formBodyTokens
        || !request.getMethod().equals("POST")
        || request.getHeader("Authorization") != null) {
      return null;
    }
    String type = request.getContentType();
    long length = request.getContentLengthLong();
    if (type == null
        || !type.toLowerCase(Locale.ROOT).startsWith(FORM)
        || length <= 0
        || length > server.maxTokenBodyBytes()) {
      return null;
    }
    String[] values = request.getParameterValues("access_token");
    if (values == null) {
      return null;
    }
    StringBuilder body = new StringBuilder();
    for (String value : values) {
      if (body.length() > 0) {
        body.append('&');
      }
      body.append("access_token=").append(URLEncoder.encode(value, StandardCharsets.UTF_8));
    }
    return body.toString();
  }

  private void write(OAuth2Exception error, HttpServletResponse response) throws IOException {
    if (errorFormat == ErrorFormat.PROBLEM_DETAILS) {
      com.udibo.httperror.servlet.ServletProblems.write(error, response);
      return;
    }
    if (response.isCommitted()) {
      throw new IllegalStateException("the response is already committed");
    }
    response.resetBuffer();
    response.setStatus(error.status());
    for (Map.Entry<String, List<String>> field : error.headers().map().entrySet()) {
      boolean first = true;
      for (String value : field.getValue()) {
        if (first) {
          response.setHeader(field.getKey(), value);
          first = false;
        } else {
          response.addHeader(field.getKey(), value);
        }
      }
    }
    byte[] body = error.toOAuth2JsonBytes();
    response.setContentType(OAuth2Exception.OAUTH2_MEDIA_TYPE);
    response.setContentLength(body.length);
    OutputStream stream = response.getOutputStream();
    stream.write(body);
    stream.flush();
  }

  @Override
  public String toString() {
    return "OAuth2Filter[" + server + "]";
  }

  /**
   * Builds an {@link OAuth2Filter}.
   *
   * @param <C> the application's client type
   * @param <U> the application's user type
   */
  public static final class Builder<C extends Client, U extends User> {
    private final ResourceServer<C, U> server;
    private RequireConditions conditions = RequireConditions.builder().build();
    private ErrorFormat errorFormat = ErrorFormat.OAUTH2;
    private boolean formBodyTokens;

    private Builder(ResourceServer<C, U> server) {
      this.server = server;
    }

    /**
     * The conditions every request must meet. Without a scope condition the server's required scope
     * applies.
     *
     * @param conditions the conditions
     * @return this builder
     */
    public Builder<C, U> require(RequireConditions conditions) {
      this.conditions = conditions;
      return this;
    }

    /**
     * How refusals are written: RFC 6749 JSON by default. The challenge is the same either way.
     *
     * @param format the format
     * @return this builder
     */
    public Builder<C, U> errorFormat(ErrorFormat format) {
      this.errorFormat = format;
      return this;
    }

    /**
     * Also accepts an {@code access_token} in a form POST body (RFC 6750 section 2.2). Off by
     * default: it makes the container parse the body's parameters, after which the body's stream is
     * spent.
     *
     * @param accept whether to accept form body tokens
     * @return this builder
     */
    public Builder<C, U> formBodyTokens(boolean accept) {
      this.formBodyTokens = accept;
      return this;
    }

    /**
     * Builds the filter.
     *
     * @return the filter
     */
    public OAuth2Filter<C, U> build() {
      return new OAuth2Filter<>(this);
    }
  }
}
