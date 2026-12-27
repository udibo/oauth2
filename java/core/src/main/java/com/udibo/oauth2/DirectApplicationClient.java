package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;
import org.jspecify.annotations.Nullable;

/**
 * One user's {@link ClientSession} bound to a registered sign-in and a trusted resource origin, as
 * an {@link OAuth2Client} (Go's {@code DirectApplicationClient}). Build it with {@link
 * ClientSession#applicationClient}; finish a sign-in with {@link ClientSession#callback(String)}.
 */
public final class DirectApplicationClient implements OAuth2Client {
  private final ClientSession session;
  private final DirectClient client;
  private final AuthorizeOptions login;
  private final String origin;

  DirectApplicationClient(ClientSession session, AuthorizeOptions login, String resourceOrigin) {
    this.session = session;
    this.client = session.client();
    client.checkRedirectUri(login.redirectUri());
    this.login = login;
    this.origin = origin(resourceOrigin, client.allowsLoopbackHttp());
  }

  private static String origin(String raw, boolean allowLoopbackHttp) {
    URI uri;
    try {
      uri = new URI(raw);
    } catch (URISyntaxException e) {
      throw new IllegalArgumentException("invalid resource origin", e);
    }
    String path = uri.getRawPath();
    if (uri.getScheme() == null
        || uri.getRawAuthority() == null
        || uri.getRawUserInfo() != null
        || uri.getRawQuery() != null
        || uri.getRawFragment() != null
        || (path != null && !path.isEmpty() && !path.equals("/"))) {
      throw new IllegalArgumentException("a resource origin is scheme://host[:port]");
    }
    String origin = uri.getScheme() + "://" + uri.getRawAuthority();
    DirectClient.checkEndpoint(origin, allowLoopbackHttp);
    return origin;
  }

  /**
   * The session this client acts for.
   *
   * @return the session
   */
  public ClientSession session() {
    return session;
  }

  @Override
  public String login(@Nullable String returnTo) throws Exception {
    return session.authorize(
        new AuthorizeOptions(
            login.redirectUri(),
            login.scope(),
            login.params(),
            login.maxAge(),
            returnTo,
            login.replacesSession(),
            login.scopeForwarded(),
            login.origin()));
  }

  @Override
  public @Nullable String logout(@Nullable String returnTo) throws Exception {
    String redirect = null;
    if (returnTo != null && !returnTo.isEmpty()) {
      redirect = continuation(returnTo);
    }
    ClientToken old = session.end();
    Secret hint = old == null ? null : old.idToken();
    if (redirect == null
        && client.configuredEndpoint("end_session_endpoint") == null
        && client.issuer() == null) {
      return null;
    }
    return client.endSessionUrl(redirect, hint);
  }

  /** {@code returnTo} resolved against the redirect URI, which must keep its origin. */
  private String continuation(String returnTo) {
    URI base = URI.create(login.redirectUri());
    URI resolved;
    try {
      resolved = base.resolve(new URI(returnTo));
    } catch (URISyntaxException | IllegalArgumentException e) {
      throw new IllegalArgumentException("invalid logout continuation", e);
    }
    if (returnTo.indexOf('\\') >= 0
        || !Objects.equals(resolved.getScheme(), base.getScheme())
        || !Objects.equals(resolved.getRawAuthority(), base.getRawAuthority())
        || resolved.getRawUserInfo() != null) {
      throw new IllegalArgumentException("logout continuation outside the application origin");
    }
    String redirect = resolved.toString();
    client.checkRedirectUri(redirect);
    return redirect;
  }

  @Override
  public SessionState getSession() throws Exception {
    ClientToken token = session.readToken();
    if (token == null) {
      return SessionState.SIGNED_OUT;
    }
    boolean refreshable = token.refreshToken() != null && !token.refreshToken().isEmpty();
    if (token.accessToken().isEmpty()) {
      return refreshable
          ? new SessionState(true, null, Duration.ZERO, null)
          : SessionState.SIGNED_OUT;
    }
    Duration expiresIn = null;
    Instant expiresAt = token.expiresAt();
    if (expiresAt != null) {
      expiresIn = Duration.between(client.clock().instant(), expiresAt);
      if (expiresIn.isNegative() || expiresIn.isZero()) {
        return refreshable
            ? new SessionState(true, null, Duration.ZERO, null)
            : SessionState.SIGNED_OUT;
      }
    }
    return new SessionState(true, user(token), expiresIn, null);
  }

  /** The verified ID token's claims, else UserInfo when the issuer has it, else none. */
  private @Nullable Map<String, @Nullable Object> user(ClientToken token)
      throws InterruptedException {
    Secret idToken = token.idToken();
    if (idToken != null && !idToken.isEmpty()) {
      return client.verifyIdToken(token, null);
    }
    if (client.configuredEndpoint("userinfo_endpoint") != null) {
      return client.userInfo(token, null);
    }
    Scope scope = token.scope();
    if (client.issuer() != null
        && scope != null
        && scope.contains("openid")
        && client.discover().get("userinfo_endpoint") instanceof String url
        && !url.isEmpty()) {
      return client.userInfo(token, null);
    }
    return null;
  }

  @Override
  public SessionState renewSession() throws Exception {
    ClientToken token = session.readToken();
    if (token != null && token.refreshToken() != null && !token.refreshToken().isEmpty()) {
      session.refresh(null);
    }
    return getSession();
  }

  @Override
  public @Nullable Map<String, @Nullable Object> getUser() throws Exception {
    return getSession().user();
  }

  @Override
  public HttpResponse send(HttpRequest request) throws Exception {
    return session.sendResource(request, origin);
  }

  @Override
  public Subscription subscribe(Consumer<ClientEvent> listener) {
    return session.subscribe(listener);
  }

  @Override
  public String toString() {
    return "DirectApplicationClient[" + origin + "]";
  }
}
