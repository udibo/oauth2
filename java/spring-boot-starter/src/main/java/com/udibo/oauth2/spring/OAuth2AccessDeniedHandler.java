package com.udibo.oauth2.spring;

import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.servlet.ErrorFormat;
import com.udibo.oauth2.servlet.ServletExchange;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.access.AccessDeniedHandler;

/**
 * Answers an authenticated request that a Spring authorization rule refused: 403 {@code
 * insufficient_permissions} without a challenge. Spring cannot say which grant was missing, so the
 * response never claims a scope; use the resource server's required scope (or {@code
 * RequireConditions}) for an RFC 6750 {@code insufficient_scope} challenge.
 */
public final class OAuth2AccessDeniedHandler implements AccessDeniedHandler {
  private final ErrorFormat errorFormat;

  /**
   * Creates the handler.
   *
   * @param errorFormat how the refusal is written
   */
  public OAuth2AccessDeniedHandler(ErrorFormat errorFormat) {
    this.errorFormat = errorFormat;
  }

  @Override
  public void handle(
      HttpServletRequest request, HttpServletResponse response, AccessDeniedException cause)
      throws IOException {
    ServletExchange.write(
        OAuth2Exception.builder(ErrorCode.Standard.INSUFFICIENT_PERMISSIONS).build(),
        response,
        errorFormat);
  }
}
