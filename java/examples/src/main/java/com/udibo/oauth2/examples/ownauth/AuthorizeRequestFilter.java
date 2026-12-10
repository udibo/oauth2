package com.udibo.oauth2.examples.ownauth;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.util.Collections;
import java.util.List;

/**
 * Binds the request's {@link IssuerSession} while {@code /oauth2/authorize} and {@code /device}
 * run, so the code and device stores record the IDP session that granted each, and the consent
 * handler can read the decision cookie.
 */
final class AuthorizeRequestFilter implements Filter {
  private final IdpSessions sessions;

  AuthorizeRequestFilter(IdpSessions sessions) {
    this.sessions = sessions;
  }

  @Override
  public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
      throws IOException, ServletException {
    if (!(request instanceof HttpServletRequest http)) {
      chain.doFilter(request, response);
      return;
    }
    List<String> cookies = Collections.list(http.getHeaders("Cookie"));
    String idp = Web.cookie(cookies, IdpSessions.COOKIE);
    IssuerSession bound =
        new IssuerSession(
            idp != null && sessions.isLive(idp) ? idp : null,
            Web.cookie(cookies, Consents.COOKIE),
            http.getQueryString());
    IssuerSession.Binding binding = IssuerSession.bind(bound);
    try {
      chain.doFilter(request, response);
    } finally {
      binding.close();
    }
  }
}
