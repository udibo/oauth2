package com.udibo.oauth2.spring;

import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.servlet.ErrorFormat;
import com.udibo.oauth2.servlet.ServletExchange;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Authenticates requests in a Spring Security filter chain with a {@link ResourceServer}. A request
 * without a credential passes through unauthenticated, so the chain's authorization rules decide
 * whether it needed one (and the {@link OAuth2AuthenticationEntryPoint} then answers with the
 * challenge). A request whose credential is refused gets the refusal, with its status and
 * challenge, and the chain stops. A verified token becomes an {@link OAuth2TokenAuthentication}.
 */
public final class ResourceServerAuthenticationFilter extends OncePerRequestFilter {
  private final ResourceServer<?, ?> server;
  private final ErrorFormat errorFormat;
  private final boolean formBodyTokens;
  private SecurityContextHolderStrategy contexts = SecurityContextHolder.getContextHolderStrategy();

  /**
   * Creates the filter.
   *
   * @param server the resource server
   * @param errorFormat how refusals are written
   * @param formBodyTokens whether a form POST body's {@code access_token} is read
   */
  public ResourceServerAuthenticationFilter(
      ResourceServer<?, ?> server, ErrorFormat errorFormat, boolean formBodyTokens) {
    this.server = server;
    this.errorFormat = errorFormat;
    this.formBodyTokens = formBodyTokens;
  }

  /**
   * Sets the security context strategy; the global one by default.
   *
   * @param strategy the strategy
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy strategy) {
    this.contexts = strategy;
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    Token<?, ?> token;
    try {
      token =
          server.authenticate(
              ServletExchange.request(request, formBodyTokens, server.maxTokenBodyBytes()));
    } catch (OAuth2Exception e) {
      if (e.code() == ErrorCode.Standard.ACCESS_DENIED) {
        chain.doFilter(request, response);
        return;
      }
      contexts.clearContext();
      ServletExchange.write(e, response, errorFormat);
      return;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new ServletException("interrupted while authenticating", e);
    } catch (Exception e) {
      throw new ServletException("authentication failed", e);
    }
    SecurityContext context = contexts.createEmptyContext();
    context.setAuthentication(new OAuth2TokenAuthentication(token));
    contexts.setContext(context);
    chain.doFilter(request, response);
  }
}
