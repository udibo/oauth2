package com.udibo.oauth2.examples.ownauth;

import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Records the consent decision server-side, once, bound to the signed-in user, the client and the
 * requested scope, then sends the browser back to the authorize URL with the decision's id in a
 * short-lived cookie scoped to {@code /oauth2}.
 */
@RestController
class ConsentController {
  private final IdpSessions sessions;
  private final Consents consents;

  ConsentController(IdpSessions sessions, Consents consents) {
    this.sessions = sessions;
    this.consents = consents;
  }

  @PostMapping("/consent")
  ResponseEntity<String> record(
      @CookieValue(name = IdpSessions.COOKIE, required = false) @Nullable String session,
      @RequestParam(defaultValue = "") String decision,
      @RequestParam(name = "authorize_query", defaultValue = "") String authorizeQuery) {
    IdpSessions.SignedIn signedIn = sessions.read(session);
    if (signedIn == null) {
      return Web.page(HttpStatus.FORBIDDEN, "Sign in to continue");
    }
    String query = authorizeQuery.startsWith("?") ? authorizeQuery.substring(1) : authorizeQuery;
    String clientId = Web.queryParam(query, "client_id");
    String scope = Web.queryParam(query, "scope");
    String id =
        consents.record(
            signedIn.userId(),
            clientId == null ? "" : clientId,
            scope == null ? "" : scope,
            decision.equals("approve"));
    return Web.redirect(
        "/oauth2/authorize" + (query.isEmpty() ? "" : "?" + query),
        Consents.COOKIE
            + "="
            + id
            + "; Path=/oauth2; HttpOnly; SameSite=Lax; Max-Age="
            + Consents.TTL.toSeconds());
  }
}
