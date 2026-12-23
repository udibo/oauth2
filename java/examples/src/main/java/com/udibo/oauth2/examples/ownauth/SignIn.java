package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.AuthenticationContext;
import com.udibo.oauth2.AuthorizeAuthenticationRequest;
import com.udibo.oauth2.UserAuthentication;
import com.udibo.oauth2.UserAuthenticator;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * Answers the authorize endpoint's "who is signed in": the IDP session's user, with when it signed
 * in as {@code auth_time}. It reports a fresh sign-in only when that session signed in for this
 * exact authorize URL within the last ten minutes; otherwise, when the request asks for a fresh
 * sign-in ({@code prompt=login}) or a recent one ({@code max_age}), it sends the user to {@code
 * /login}, which records the URL it returns to on the new session.
 */
final class SignIn implements UserAuthenticator<DemoClient, DemoUser> {
  static final Duration REAUTHENTICATION_WINDOW = Duration.ofMinutes(10);

  private final IdpSessions sessions;
  private final DemoUsers users;
  private final Clock clock;

  SignIn(IdpSessions sessions, DemoUsers users, Clock clock) {
    this.sessions = sessions;
    this.users = users;
    this.clock = clock;
  }

  static String pathAndQuery(URI uri) {
    return uri.getRawPath() + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery());
  }

  @Override
  public UserAuthentication<DemoUser> authenticate(
      HttpRequest request, AuthorizeAuthenticationRequest<DemoClient> authentication) {
    String returnTo = pathAndQuery(request.uri());
    UserAuthentication<DemoUser> login =
        new UserAuthentication.Reply<>(
            HttpResponse.of(
                302,
                HttpHeaders.of("Location", "/login?return_to=" + Web.encode(returnTo)),
                new byte[0]));
    IdpSessions.SignedIn session = sessions.read(IssuerSession.current().idpSession());
    DemoUser user = session == null ? null : users.user(session.userId());
    if (session == null || user == null) {
      return login;
    }
    Instant now = clock.instant();
    boolean reauthenticated =
        returnTo.equals(session.signedInFor())
            && !session.authTime().plus(REAUTHENTICATION_WINDOW).isBefore(now);
    AuthenticationContext context = new AuthenticationContext(session.authTime(), null, List.of());
    if (!authentication.authentication().satisfiedBy(context, reauthenticated, now)) {
      return login;
    }
    return UserAuthentication.SignedIn.of(user).withAuthentication(context, reauthenticated);
  }
}
