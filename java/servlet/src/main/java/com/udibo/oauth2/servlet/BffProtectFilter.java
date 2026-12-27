package com.udibo.oauth2.servlet;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.User;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.bff.Protected;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * Protects routes the BFF's own server answers, such as server-rendered pages or an API it hosts,
 * with {@link Bff#protect}: the session cookie's access token (refreshed when due) or the request's
 * own bearer token goes through the resource server. A request with a session cookie must carry the
 * BFF's CSRF header. On success the cookies the session needs are set and the verified {@link
 * Token} is a request attribute, read with {@link #token}; otherwise the BFF's refusal is written
 * and the chain does not run.
 *
 * <p>The request body is never read, so the routes behind the filter can read it. A session store
 * failure is written as the {@link OAuth2Exception} it raises; anything else propagates as a {@link
 * ServletException}.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public final class BffProtectFilter<TClient extends Client, TUser extends User> implements Filter {
  /** The request attribute holding the verified {@link Token}. */
  public static final String TOKEN_ATTRIBUTE = BffProtectFilter.class.getName() + ".token";

  private final Bff bff;
  private final ResourceServer<TClient, TUser> resource;
  private final @Nullable Scope scope;

  private BffProtectFilter(Builder<TClient, TUser> b) {
    this.bff = b.bff;
    this.resource = b.resource;
    this.scope = b.scope;
  }

  /**
   * A builder for a filter that checks sessions of {@code bff} with {@code resource}.
   *
   * @param bff the BFF whose sessions to read
   * @param resource the resource server that verifies the token
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the builder
   */
  public static <TClient extends Client, TUser extends User> Builder<TClient, TUser> builder(
      Bff bff, ResourceServer<TClient, TUser> resource) {
    return new Builder<>(bff, resource);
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
      throw new IllegalStateException("the request was not authenticated by BffProtectFilter");
    }
    return (Token<TClient, TUser>) token;
  }

  @Override
  public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
      throws IOException, ServletException {
    if (!(request instanceof HttpServletRequest http)
        || !(response instanceof HttpServletResponse out)) {
      throw new ServletException("BffProtectFilter needs an HTTP request and response");
    }
    Protected<TClient, TUser> decision;
    try {
      decision = bff.protect(resource, ServletExchange.request(http, false, 0), scope);
    } catch (OAuth2Exception e) {
      ServletExchange.write(e, out, ErrorFormat.OAUTH2);
      return;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new ServletException("interrupted while reading the session", e);
    }
    switch (decision) {
      case Protected.Authenticated<TClient, TUser> admitted -> {
        admitted.setCookies().forEach(cookie -> out.addHeader("Set-Cookie", cookie));
        request.setAttribute(TOKEN_ATTRIBUTE, admitted.token());
        chain.doFilter(request, response);
      }
      case Protected.Respond<TClient, TUser> refused ->
          ServletExchange.write(refused.response(), out, "HEAD".equals(http.getMethod()));
    }
  }

  @Override
  public String toString() {
    return "BffProtectFilter[" + resource + (scope == null ? "" : ", scope=" + scope) + "]";
  }

  /**
   * Builds a {@link BffProtectFilter}.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public static final class Builder<TClient extends Client, TUser extends User> {
    private final Bff bff;
    private final ResourceServer<TClient, TUser> resource;
    private @Nullable Scope scope;

    private Builder(Bff bff, ResourceServer<TClient, TUser> resource) {
      this.bff = Objects.requireNonNull(bff, "bff");
      this.resource = Objects.requireNonNull(resource, "resource");
    }

    /**
     * The scope the routes need. Without one the resource server's own required scope applies.
     *
     * @param scope the scope, or {@code null} for the server's own
     * @return this builder
     */
    public Builder<TClient, TUser> scope(@Nullable Scope scope) {
      this.scope = scope;
      return this;
    }

    /**
     * Builds the filter.
     *
     * @return the filter
     */
    public BffProtectFilter<TClient, TUser> build() {
      return new BffProtectFilter<>(this);
    }
  }
}
