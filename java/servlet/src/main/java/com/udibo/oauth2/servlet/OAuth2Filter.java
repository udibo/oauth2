package com.udibo.oauth2.servlet;

import com.udibo.oauth2.Authorization;
import com.udibo.oauth2.Client;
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
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public final class OAuth2Filter<TClient extends Client, TUser extends User> implements Filter {
  /** The request attribute holding the verified {@link Token}. */
  public static final String TOKEN_ATTRIBUTE = OAuth2Filter.class.getName() + ".token";

  /** The request attribute holding the token's {@link Authorization}. */
  public static final String AUTHORIZATION_ATTRIBUTE =
      OAuth2Filter.class.getName() + ".authorization";

  private final ResourceServer<TClient, TUser> server;
  private final RequireConditions conditions;
  private final ErrorFormat errorFormat;
  private final boolean formBodyTokens;

  private OAuth2Filter(Builder<TClient, TUser> b) {
    this.server = b.server;
    this.conditions = b.conditions;
    this.errorFormat = b.errorFormat;
    this.formBodyTokens = b.formBodyTokens;
  }

  /**
   * A builder for a filter over {@code server}.
   *
   * @param server the resource server
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the builder
   */
  public static <TClient extends Client, TUser extends User> Builder<TClient, TUser> builder(
      ResourceServer<TClient, TUser> server) {
    return new Builder<>(server);
  }

  /**
   * The verified token of a request this filter admitted.
   *
   * @param request the request
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the token
   * @throws IllegalStateException when the request did not pass through the filter
   */
  @SuppressWarnings("unchecked")
  public static <TClient extends Client, TUser extends User> Token<TClient, TUser> token(
      ServletRequest request) {
    if (!(request.getAttribute(TOKEN_ATTRIBUTE) instanceof Token<?, ?> token)) {
      throw new IllegalStateException("the request was not authenticated by OAuth2Filter");
    }
    return (Token<TClient, TUser>) token;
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
    Token<TClient, TUser> token;
    Authorization authorization;
    try {
      HttpRequest translated =
          ServletExchange.request(http, formBodyTokens, server.maxTokenBodyBytes());
      token = server.authenticate(translated, conditions);
      authorization = server.authorize(token, conditions);
    } catch (OAuth2Exception e) {
      ServletExchange.write(e, out, errorFormat);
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

  @Override
  public String toString() {
    return "OAuth2Filter[" + server + "]";
  }

  /**
   * Builds an {@link OAuth2Filter}.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public static final class Builder<TClient extends Client, TUser extends User> {
    private final ResourceServer<TClient, TUser> server;
    private RequireConditions conditions = RequireConditions.builder().build();
    private ErrorFormat errorFormat = ErrorFormat.OAUTH2;
    private boolean formBodyTokens;

    private Builder(ResourceServer<TClient, TUser> server) {
      this.server = server;
    }

    /**
     * The conditions every request must meet. Without a scope condition the server's required scope
     * applies.
     *
     * @param conditions the conditions
     * @return this builder
     */
    public Builder<TClient, TUser> require(RequireConditions conditions) {
      this.conditions = conditions;
      return this;
    }

    /**
     * How refusals are written: RFC 6749 JSON by default. The challenge is the same either way.
     *
     * @param format the format
     * @return this builder
     */
    public Builder<TClient, TUser> errorFormat(ErrorFormat format) {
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
    public Builder<TClient, TUser> formBodyTokens(boolean accept) {
      this.formBodyTokens = accept;
      return this;
    }

    /**
     * Builds the filter.
     *
     * @return the filter
     */
    public OAuth2Filter<TClient, TUser> build() {
      return new OAuth2Filter<>(this);
    }
  }
}
