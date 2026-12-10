package com.udibo.oauth2.examples.externalauth;

import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.servlet.BffProtectFilter;
import jakarta.servlet.http.HttpServletRequest;
import java.util.LinkedHashMap;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The protected API. A {@link BffProtectFilter} in front of each route turns the session cookie
 * into the session's access token and checks it by introspection at the identity provider, with the
 * scope the route needs; each route then reads the verified token.
 */
@RestController
class ApiController {
  private static Map<String, @Nullable Object> describe(
      HttpServletRequest request, String message, boolean withClient) {
    Token<ExternalClient, ExternalUser> token = BffProtectFilter.token(request);
    Map<String, @Nullable Object> body = new LinkedHashMap<>();
    body.put("message", message);
    ExternalUser user = token.user();
    body.put("sub", user == null ? null : user.id());
    if (withClient) {
      body.put("client", token.client().id());
    }
    Scope scope = token.scope();
    body.put("scope", scope == null ? null : scope.toString());
    return body;
  }

  @GetMapping("/api/me")
  Map<String, @Nullable Object> me(HttpServletRequest request) {
    return describe(request, "Any valid token.", true);
  }

  @GetMapping("/api/write")
  Map<String, @Nullable Object> write(HttpServletRequest request) {
    return describe(request, "Required scope: write.", false);
  }

  @GetMapping("/api/admin")
  Map<String, @Nullable Object> admin(HttpServletRequest request) {
    return describe(request, "Required scope: admin.", false);
  }
}
