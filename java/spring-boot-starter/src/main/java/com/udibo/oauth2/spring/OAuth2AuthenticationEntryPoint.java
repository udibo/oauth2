package com.udibo.oauth2.spring;

import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.servlet.ErrorFormat;
import com.udibo.oauth2.servlet.ServletExchange;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;

/**
 * Answers a request that needed authentication and carried no credential: 401 {@code access_denied}
 * with the resource server's bare challenge.
 */
public final class OAuth2AuthenticationEntryPoint implements AuthenticationEntryPoint {
  private final ResourceServer<?, ?> server;
  private final ErrorFormat errorFormat;

  /**
   * Creates the entry point.
   *
   * @param server the resource server, for its challenge
   * @param errorFormat how the refusal is written
   */
  public OAuth2AuthenticationEntryPoint(ResourceServer<?, ?> server, ErrorFormat errorFormat) {
    this.server = server;
    this.errorFormat = errorFormat;
  }

  @Override
  public void commence(
      HttpServletRequest request, HttpServletResponse response, AuthenticationException cause)
      throws IOException {
    ServletExchange.write(server.unauthenticated(), response, errorFormat);
  }
}
