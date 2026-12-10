package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.AuthenticationRequest;
import com.udibo.oauth2.ConsentDecision;
import com.udibo.oauth2.ConsentHandler;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import org.jspecify.annotations.Nullable;

/**
 * Answers the authorize endpoint's "did they consent": the decision the consent form recorded for
 * this user, client and scope, else the consent page. The granted scope is narrowed to what the
 * user may grant.
 */
final class Approval implements ConsentHandler<DemoClient, DemoUser> {
  private final Consents consents;

  Approval(Consents consents) {
    this.consents = consents;
  }

  @Override
  public ConsentDecision handle(
      DemoClient client,
      @Nullable Scope scope,
      DemoUser user,
      AuthenticationRequest authentication) {
    IssuerSession bound = IssuerSession.current();
    String rawScope = Web.queryParam(bound.query(), "scope");
    Boolean approved =
        consents.take(bound.consentId(), user.id(), client.id(), rawScope == null ? "" : rawScope);
    Scope granted = scope == null ? null : scope.intersection(user.maxScope());
    if (approved == null) {
      String query = bound.query() == null ? "" : "?" + bound.query();
      String html =
          page(client, granted == null || granted.isEmpty() ? null : granted, user, query);
      return new ConsentDecision.Reply(
          HttpResponse.of(
              200,
              HttpHeaders.of("Content-Type", "text/html; charset=UTF-8"),
              html.getBytes(StandardCharsets.UTF_8)));
    }
    return approved ? new ConsentDecision.Approved(granted) : new ConsentDecision.Declined();
  }

  /** The consent page for {@code client}, showing what the user can grant of the request. */
  static String page(
      DemoClient client, @Nullable Scope scope, DemoUser user, String authorizeQuery) {
    String clientName = Web.escape(client.name());
    StringBuilder scopes = new StringBuilder();
    for (String token : scope == null ? java.util.List.of("(default)") : scope.tokens()) {
      scopes.append("<li><code>").append(Web.escape(token)).append("</code></li>");
    }
    String returnTo = Web.escape("/oauth2/authorize" + authorizeQuery);
    return """
    <!doctype html>
    <title>Authorize %1$s</title>
    <h1>Authorize <em>%1$s</em></h1>
    <p>
      Signed in as <strong>%2$s</strong>.
      <form style="display:inline" method="post" action="/logout">
        <input type="hidden" name="return_to" value="%3$s">
        <button type="submit">Sign out &amp; switch user</button>
      </form>
    </p>
    <p>%1$s is requesting access to:</p>
    <ul>%4$s</ul>
    <form method="post" action="/consent">
      <input type="hidden" name="authorize_query" value="%5$s">
      <button name="decision" value="approve" type="submit">Approve</button>
      <button name="decision" value="deny" type="submit">Deny</button>
    </form>
    """
        .formatted(
            clientName, Web.escape(user.login()), returnTo, scopes, Web.escape(authorizeQuery));
  }
}
