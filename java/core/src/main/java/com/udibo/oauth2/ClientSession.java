package com.udibo.oauth2;

import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Semaphore;
import java.util.function.Consumer;
import org.jspecify.annotations.Nullable;

/**
 * One user's pending sign-in and credentials, on top of a {@link DirectClient} (which holds no
 * user's tokens). Create one with {@link DirectClient#newSession} for a single-user application, or
 * {@link DirectClient#openSession} to keep the credential in a {@link ClientCredentialStore}.
 *
 * <p>Operations that can change the credential run one at a time, resource requests included,
 * because they can refresh. Each change commits (to the store, when there is one) before the
 * operation returns and before listeners hear of it. Listeners run after the session is released,
 * so they may call the session.
 */
public final class ClientSession {
  private final DirectClient client;
  private final @Nullable ClientCredentialStore store;
  private final @Nullable ClientCredentialKey key;
  private final Semaphore gate = new Semaphore(1);
  private final ClientEvents events = new ClientEvents();
  private final MemoryAuthRequestStorage pending;
  private @Nullable ClientCredentialLease lease;
  private @Nullable Secret pendingBinding;
  private @Nullable String pendingRedirect;
  private volatile @Nullable ClientToken current;

  ClientSession(
      DirectClient client,
      @Nullable ClientCredentialStore store,
      @Nullable ClientCredentialKey key) {
    this.client = client;
    this.store = store;
    this.key = key;
    this.pending = MemoryAuthRequestStorage.builder().maxEntries(1).clock(client.clock()).build();
  }

  /**
   * The credential this instance last observed. {@link #readToken} reloads a shared store.
   *
   * @return the token, or {@code null} when signed out
   */
  public @Nullable ClientToken token() {
    return current;
  }

  /**
   * Reloads the committed credential, including other instances' changes.
   *
   * @return the token, or {@code null} when signed out
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the store fails
   */
  public @Nullable ClientToken readToken() throws Exception {
    lock();
    ClientToken token = current;
    finish(List.of());
    return token;
  }

  /**
   * Adds a listener for this session's events.
   *
   * @param listener receives events in commit order
   * @return stops delivery to this listener
   * @see ClientEvents#subscribe
   */
  public Runnable subscribe(Consumer<ClientEvent> listener) {
    return events.subscribe(listener);
  }

  /**
   * Begins a browser sign-in. A successful call replaces any earlier pending sign-in, whose
   * callback then fails.
   *
   * @param options the request
   * @return the authorization URL
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception as {@link DirectClient#authorize} throws
   */
  public String authorize(AuthorizeOptions options) throws Exception {
    lock();
    try {
      Secret binding = Secret.of(Crypto.randomToken());
      String url = client.authorize(pending, binding, options);
      pendingBinding = binding;
      pendingRedirect = options.redirectUri();
      finish(List.of());
      return url;
    } catch (Exception e) {
      throw finishFailure(e, false, List.of());
    }
  }

  /**
   * Completes this session's pending sign-in and commits its tokens.
   *
   * @param callbackUrl the full URL the browser returned to
   * @return the exchange; its token still carries the refresh token
   * @throws UpstreamOAuth2Exception {@code invalid_grant} when there is no pending sign-in, or as
   *     {@link DirectClient#callback} throws
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the store fails
   */
  public CodeExchange callback(String callbackUrl) throws Exception {
    lock();
    try {
      Secret binding = pendingBinding;
      String redirect = pendingRedirect;
      if (binding == null || redirect == null) {
        throw new UpstreamOAuth2Exception(
            ErrorCode.Standard.INVALID_GRANT, "no pending authorization request", null, null);
      }
      CodeExchange result = client.callback(pending, binding, redirect, callbackUrl);
      pendingBinding = null;
      pendingRedirect = null;
      return commitSignIn(result);
    } catch (Exception e) {
      throw finishFailure(e, false, List.of());
    }
  }

  /**
   * Completes a sign-in started with {@link DirectClient#authorize} on shared storage (so any
   * instance can finish it) and commits its tokens to this session.
   *
   * @param storage where the pending sign-in lives
   * @param browserBinding the initiating browser's binding
   * @param redirectUri the redirect URI of the sign-in
   * @param callbackUrl the full URL the browser returned to
   * @return the exchange
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception as {@link DirectClient#callback} throws, or when the store fails
   */
  public CodeExchange callback(
      AuthRequestStorage storage, Secret browserBinding, String redirectUri, String callbackUrl)
      throws Exception {
    lock();
    try {
      CodeExchange result = client.callback(storage, browserBinding, redirectUri, callbackUrl);
      pendingBinding = null;
      pendingRedirect = null;
      return commitSignIn(result);
    } catch (Exception e) {
      throw finishFailure(e, false, List.of());
    }
  }

  private CodeExchange commitSignIn(CodeExchange result) throws Exception {
    commitIssued(result.token());
    finish(List.of(new ClientEvent.Authenticated(withoutRefreshToken(result.token()))));
    return result;
  }

  /**
   * Refreshes the session's credential and commits the result before notifying listeners. An {@code
   * invalid_grant} answer clears the dead session. With a store, the refresh token is spent in
   * storage before it is sent, so a lost response or a crash cannot replay a rotated refresh token
   * (which would revoke its family); after such a failure the access token stays usable until it
   * expires, and a new sign-in replaces it.
   *
   * @param scope a narrower scope, or {@code null}
   * @return the new token
   * @throws UpstreamOAuth2Exception {@code invalid_request} when the session has no refresh token,
   *     or as {@link DirectClient#refresh} throws
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the store fails
   */
  public ClientToken refresh(@Nullable Scope scope) throws Exception {
    lock();
    ClientToken rotated;
    try {
      ClientToken old = current;
      if (old == null || old.refreshToken() == null) {
        throw new UpstreamOAuth2Exception(
            ErrorCode.Standard.INVALID_REQUEST, "the session has no refresh token", null, null);
      }
      rotated = refreshToken(old, scope);
    } catch (Exception e) {
      throw finishFailure(e, true, List.of());
    }
    try {
      commitIssued(rotated);
    } catch (Exception e) {
      throw finishFailure(e, false, List.of());
    }
    finish(List.of(new ClientEvent.TokenRefreshed(withoutRefreshToken(rotated))));
    return rotated;
  }

  /**
   * Sends a request to a trusted resource origin with the session's token, like {@link
   * DirectClient#sendResource}. An {@code invalid_token} challenge is retried once after a refresh;
   * a successful rotation is kept even when the retry fails.
   *
   * @param request the request, which must target {@code resourceOrigin}
   * @param resourceOrigin the resource's origin
   * @return the resource's response
   * @throws IllegalStateException when the session has no token
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception as {@link DirectClient#sendResource} or {@link #refresh} throws
   */
  public HttpResponse sendResource(HttpRequest request, String resourceOrigin) throws Exception {
    lock();
    ClientToken old = current;
    ClientToken rotated;
    HttpResponse response;
    try {
      if (old == null) {
        throw new IllegalStateException("the session has no token");
      }
      response = client.sendResource(request, resourceOrigin, old);
      if (!DirectClient.needsRefresh(response, old)) {
        finish(List.of());
        return response;
      }
      rotated = refreshToken(old, null);
    } catch (Exception e) {
      throw finishFailure(e, true, List.of());
    }
    try {
      commitIssued(rotated);
    } catch (Exception e) {
      throw finishFailure(e, false, List.of());
    }
    List<ClientEvent> committed =
        List.of(new ClientEvent.TokenRefreshed(withoutRefreshToken(rotated)));
    try {
      response = client.sendResource(request, resourceOrigin, rotated);
    } catch (Exception e) {
      throw finishFailure(e, false, committed);
    }
    finish(committed);
    return response;
  }

  /**
   * This session as an {@link OAuth2Client}: sign-ins use {@code login} (its {@code returnTo} is
   * replaced by each {@link OAuth2Client#login} call's), and requests go to {@code resourceOrigin}.
   *
   * @param login the sign-in request
   * @param resourceOrigin the trusted resource origin, {@code scheme://host[:port]}
   * @return the application client
   * @throws IllegalArgumentException when the redirect URI or the origin is unsafe
   */
  public DirectApplicationClient applicationClient(AuthorizeOptions login, String resourceOrigin) {
    return new DirectApplicationClient(this, login, resourceOrigin);
  }

  /**
   * Signs out locally: forgets the pending sign-in and clears the credential, then revokes the old
   * refresh token. The local sign-out stands when revocation fails.
   *
   * @throws UpstreamOAuth2Exception when revocation fails
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the store fails
   */
  public void logout() throws Exception {
    end();
  }

  /** Signs out and returns the credential that was cleared, for the application client. */
  @Nullable ClientToken end() throws Exception {
    lock();
    ClientToken old = current;
    try {
      pendingBinding = null;
      pendingRedirect = null;
      replace(null);
    } catch (Exception e) {
      throw finishFailure(e, false, List.of());
    }
    finish(List.of(new ClientEvent.LoggedOut(ClientEvent.Reason.USER)));
    Secret refreshToken = old == null ? null : old.refreshToken();
    if (refreshToken != null) {
      client.revoke(refreshToken, TokenTypeHint.REFRESH_TOKEN);
    }
    return old;
  }

  DirectClient client() {
    return client;
  }

  private void lock() throws Exception {
    gate.acquire();
    ClientCredentialStore s = store;
    ClientCredentialKey k = key;
    if (s == null || k == null) {
      return;
    }
    ClientCredentialLease acquired;
    try {
      acquired = s.acquire(k);
    } catch (Exception e) {
      gate.release();
      throw e;
    }
    if (acquired == null) {
      gate.release();
      throw new IllegalStateException("the store returned no credential lease");
    }
    try {
      current = acquired.load();
    } catch (Exception e) {
      acquired.close();
      gate.release();
      throw e;
    }
    lease = acquired;
  }

  /** Queues committed events, releases the session, then delivers them outside every lock. */
  private void finish(List<ClientEvent> committed) {
    boolean drain = events.enqueue(committed);
    ClientCredentialLease held = lease;
    lease = null;
    if (held != null) {
      held.close();
    }
    gate.release();
    if (drain) {
      events.drain();
    }
  }

  private Exception finishFailure(Exception error, boolean refreshing, List<ClientEvent> prior) {
    List<ClientEvent> out = new ArrayList<>(prior);
    if (refreshing
        && error instanceof UpstreamOAuth2Exception upstream
        && upstream.code() == ErrorCode.Standard.INVALID_GRANT) {
      try {
        commitIssued(null);
        out.add(new ClientEvent.LoggedOut(ClientEvent.Reason.INVALID_GRANT));
      } catch (Exception clearError) {
        error.addSuppressed(clearError);
        out.add(new ClientEvent.Failed(error));
      }
    } else if (!(error instanceof InterruptedException)) {
      out.add(new ClientEvent.Failed(error));
    }
    finish(out);
    return error;
  }

  private void replace(@Nullable ClientToken token) throws Exception {
    ClientCredentialLease held = lease;
    if (held != null) {
      held.replace(token);
    }
    current = token;
  }

  /** The issuer has already rotated, so finish the local write even when interrupted. */
  private void commitIssued(@Nullable ClientToken token) throws Exception {
    boolean interrupted = Thread.interrupted();
    try {
      replace(token);
    } finally {
      if (interrupted) {
        Thread.currentThread().interrupt();
      }
    }
  }

  private ClientToken refreshToken(ClientToken old, @Nullable Scope scope) throws Exception {
    Secret refreshToken = old.refreshToken();
    if (refreshToken == null) {
      throw new IllegalStateException("the session has no refresh token");
    }
    if (lease != null) {
      // Spend the refresh token in durable storage before presenting it.
      replace(withoutRefreshToken(old));
    }
    return client.refresh(refreshToken, scope, VerifyIssuerOptions.DEFAULTS, old.idToken());
  }

  static ClientToken withoutRefreshToken(ClientToken token) {
    return new ClientToken(
        token.accessToken(),
        token.tokenType(),
        null,
        token.idToken(),
        token.scope(),
        token.expiresAt());
  }

  @Override
  public String toString() {
    return key == null ? "ClientSession" : "ClientSession[stored]";
  }
}
