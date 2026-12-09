package com.udibo.oauth2.examples.apiservice;

import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.User;
import com.udibo.oauth2.spring.OAuth2TokenAuthentication;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** The API routes; the security chain in {@link ApiService} decides who reaches them. */
@RestController
class ApiController {
  @GetMapping("/api/public")
  Map<String, Object> publicRoute() {
    return Map.of("message", "anyone can read this");
  }

  @GetMapping({"/api/private", "/api/write", "/api/admin"})
  Map<String, Object> protectedRoute(Authentication authentication) {
    Token<?, ?> token = ((OAuth2TokenAuthentication) authentication).token();
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("client", token.client().id());
    Scope scope = token.scope();
    body.put("scope", scope == null ? "" : scope.toString());
    User user = token.user();
    if (user != null) {
      body.put("user", user.id());
    }
    return body;
  }
}
