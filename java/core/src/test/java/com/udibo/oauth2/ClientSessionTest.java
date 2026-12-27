package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

/** One user's session over a DirectClient: pending sign-in, commits, events and the store. */
class ClientSessionTest {
  private static final String AS = "https://as.example";
  private static final String REDIRECT = "https://app.example/callback";
  private static final String API = "https://api.example";
  private static final Clock CLOCK =
      Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC);

  /** Answers each request with the next queued answer and records what it was sent. */
  private static final class Queue implements HttpTransport {
    interface Answer {
      HttpResponse answer(HttpRequest request) throws Exception;
    }

    final Deque<Answer> answers = new ArrayDeque<>();
    final List<HttpRequest> sent = new ArrayList<>();

    Queue then(int status, String body) {
      return then(
          r -> HttpResponse.of(status, HttpHeaders.of("Content-Type", "application/json"), body));
    }

    Queue then(Answer answer) {
      answers.add(answer);
      return this;
    }

    @Override
    public HttpResponse send(HttpRequest request, HttpLimits limits) throws HttpTransportException {
      sent.add(request);
      try {
        return answers.remove().answer(request);
      } catch (HttpTransportException | RuntimeException e) {
        throw e;
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
    }

    String body(int index) {
      return new String(sent.get(index).body(), StandardCharsets.UTF_8);
    }
  }

  private static String token(String access, @Nullable String refresh) {
    return "{\"access_token\":\""
        + access
        + "\",\"token_type\":\"Bearer\",\"expires_in\":3600"
        + (refresh == null ? "" : ",\"refresh_token\":\"" + refresh + "\"")
        + "}";
  }

  private static DirectClient client(Queue queue) {
    return DirectClient.builder("app")
        .issuer(AS)
        .endpoint("authorization_endpoint", AS + "/authorize")
        .endpoint("token_endpoint", AS + "/token")
        .endpoint("revocation_endpoint", AS + "/revoke")
        .requireAuthorizationResponseIssuer(false)
        .clock(CLOCK)
        .transport(queue)
        .build();
  }

  private static String state(String url) {
    for (Map.Entry<String, String> pair : FormUrl.parse(URI.create(url).getRawQuery())) {
      if (pair.getKey().equals("state")) {
        return pair.getValue();
      }
    }
    throw new AssertionError("no state in " + url);
  }

  private static String returnUrl(String url) {
    return REDIRECT + "?code=c1&state=" + state(url);
  }

  private static List<ClientEvent> record(ClientSession session) {
    List<ClientEvent> events = new ArrayList<>();
    session.subscribe(events::add);
    return events;
  }

  private static ClientToken bearer(String access, @Nullable String refresh) {
    return new ClientToken(
        Secret.of(access),
        "Bearer",
        Secret.ofNullable(refresh),
        null,
        null,
        CLOCK.instant().plusSeconds(3600));
  }

  private static HttpRequest get() {
    return HttpRequest.builder("GET", URI.create(API + "/me")).build();
  }

  private static HttpResponse invalidToken() {
    return HttpResponse.of(
        401, HttpHeaders.of("WWW-Authenticate", "Bearer error=\"invalid_token\""), "");
  }

  @Test
  void callbackCommitsTheSignInAndHidesTheRefreshTokenFromListeners() throws Exception {
    Queue queue = new Queue().then(200, token("at1", "rt1"));
    ClientSession session = client(queue).newSession();
    List<ClientEvent> events = record(session);
    assertNull(session.token());
    String url = session.authorize(AuthorizeOptions.builder(REDIRECT).returnTo("/home").build());
    CodeExchange result = session.callback(returnUrl(url));
    assertEquals("/home", result.returnTo());
    assertEquals("rt1", session.token().refreshToken().expose());
    assertEquals("rt1", result.token().refreshToken().expose());
    ClientEvent.Authenticated signedIn =
        assertInstanceOf(ClientEvent.Authenticated.class, events.get(0));
    assertEquals("at1", signedIn.tokens().accessToken().expose());
    assertNull(signedIn.tokens().refreshToken());
    assertEquals(1, events.size());
  }

  @Test
  void aNewAuthorizeReplacesThePendingSignIn() throws Exception {
    Queue queue = new Queue();
    ClientSession session = client(queue).newSession();
    List<ClientEvent> events = record(session);
    String first = session.authorize(AuthorizeOptions.builder(REDIRECT).build());
    session.authorize(AuthorizeOptions.builder(REDIRECT).build());
    UpstreamOAuth2Exception refused =
        assertThrows(UpstreamOAuth2Exception.class, () -> session.callback(returnUrl(first)));
    assertEquals(ErrorCode.Standard.INVALID_GRANT, refused.code());
    assertSame(refused, assertInstanceOf(ClientEvent.Failed.class, events.get(0)).error());
    assertTrue(queue.sent.isEmpty());
  }

  @Test
  void callbackWithoutAPendingSignInIsRefused() throws Exception {
    ClientSession session = client(new Queue()).newSession();
    UpstreamOAuth2Exception refused =
        assertThrows(
            UpstreamOAuth2Exception.class, () -> session.callback(REDIRECT + "?code=c&state=s"));
    assertEquals(ErrorCode.Standard.INVALID_GRANT, refused.code());
    assertThrows(
        IllegalArgumentException.class,
        () -> session.authorize(AuthorizeOptions.builder("http://app.example/cb").build()));
  }

  @Test
  void callbackFromSharedStorageCommitsToTheSession() throws Exception {
    Queue queue = new Queue().then(200, token("at1", "rt1"));
    DirectClient client = client(queue);
    MemoryAuthRequestStorage storage = MemoryAuthRequestStorage.builder().clock(CLOCK).build();
    Secret binding = Secret.of("binding");
    String url = client.authorize(storage, binding, AuthorizeOptions.builder(REDIRECT).build());
    ClientSession session = client.newSession();
    List<ClientEvent> events = record(session);
    session.callback(storage, binding, REDIRECT, returnUrl(url));
    assertEquals("at1", session.token().accessToken().expose());
    assertInstanceOf(ClientEvent.Authenticated.class, events.get(0));
    assertThrows(
        UpstreamOAuth2Exception.class,
        () -> session.callback(storage, binding, REDIRECT, returnUrl(url)));
    assertEquals("at1", session.token().accessToken().expose());
  }

  private static ClientSession signedIn(Queue queue, ClientCredentialStore store, String access)
      throws Exception {
    ClientSession session = client(queue).openSession(store, "s1");
    queue.then(200, token(access, "rt1"));
    session.callback(returnUrl(session.authorize(AuthorizeOptions.builder(REDIRECT).build())));
    return session;
  }

  @Test
  void refreshRotatesAndClearsADeadSession() throws Exception {
    Queue queue = new Queue();
    ClientSession session = signedIn(queue, new MemoryClientCredentialStore(), "at1");
    List<ClientEvent> events = record(session);
    queue.then(200, token("at2", "rt2"));
    ClientToken rotated = session.refresh(Scope.of("read"));
    assertEquals("rt2", rotated.refreshToken().expose());
    assertEquals(
        "grant_type=refresh_token&refresh_token=rt1&scope=read&client_id=app", queue.body(1));
    assertNull(
        assertInstanceOf(ClientEvent.TokenRefreshed.class, events.get(0)).tokens().refreshToken());

    queue.then(400, "{\"error\":\"invalid_grant\"}");
    assertThrows(UpstreamOAuth2Exception.class, () -> session.refresh(null));
    assertNull(session.readToken());
    assertEquals(
        ClientEvent.Reason.INVALID_GRANT,
        assertInstanceOf(ClientEvent.LoggedOut.class, events.get(1)).reason());

    UpstreamOAuth2Exception none =
        assertThrows(UpstreamOAuth2Exception.class, () -> session.refresh(null));
    assertEquals(ErrorCode.Standard.INVALID_REQUEST, none.code());
    assertInstanceOf(ClientEvent.Failed.class, events.get(2));
  }

  @Test
  void anAmbiguousRefreshFailureSpendsTheStoredRefreshTokenButKeepsTheAccessToken()
      throws Exception {
    Queue queue = new Queue();
    MemoryClientCredentialStore store = new MemoryClientCredentialStore();
    ClientSession session = signedIn(queue, store, "at1");
    AtomicReference<@Nullable ClientToken> seen = new AtomicReference<>();
    queue.then(r -> {
      seen.set(peek(store));
      throw new HttpTransportException(HttpTransportException.Kind.FAILED, "reset", null);
    });
    assertThrows(Exception.class, () -> session.refresh(null));
    assertNull(seen.get(), "the store was leased while the refresh was in flight");
    ClientToken kept = client(queue).openSession(store, "s1").token();
    assertEquals("at1", kept.accessToken().expose());
    assertNull(kept.refreshToken());
  }

  /** Reads a stored credential from another thread, which must wait for the session's lease. */
  private static @Nullable ClientToken peek(ClientCredentialStore store) throws Exception {
    CountDownLatch done = new CountDownLatch(1);
    AtomicReference<@Nullable ClientToken> out = new AtomicReference<>();
    Thread reader =
        Thread.ofVirtual()
            .start(() -> {
              try (ClientCredentialLease lease =
                  store.acquire(new ClientCredentialKey("s1", AS, "app", AS + "/token", null))) {
                out.set(lease.load());
                done.countDown();
              } catch (Exception e) {
                throw new IllegalStateException(e);
              }
            });
    boolean finished = done.await(200, TimeUnit.MILLISECONDS);
    reader.interrupt();
    return finished ? out.get() : null;
  }

  @Test
  void sessionsOnOneStoreShareTheirCredential() throws Exception {
    Queue queue = new Queue();
    MemoryClientCredentialStore store = new MemoryClientCredentialStore();
    ClientSession first = signedIn(queue, store, "at1");
    ClientSession second = client(queue).openSession(store, "s1");
    assertEquals("at1", second.token().accessToken().expose());
    queue.then(200, token("at2", null));
    first.refresh(null);
    assertEquals("at1", second.token().accessToken().expose());
    assertEquals("at2", second.readToken().accessToken().expose());
    assertEquals("rt1", second.token().refreshToken().expose());
    assertNull(client(queue).openSession(store, "other").token());
    assertThrows(IllegalArgumentException.class, () -> client(queue).openSession(store, ""));
  }

  @Test
  void storeFailuresSurfaceAndReleaseTheSession() throws Exception {
    ClientCredentialStore failing =
        key -> {
          throw new IllegalStateException("store down");
        };
    assertThrows(IllegalStateException.class, () -> client(new Queue()).openSession(failing, "s1"));
    ClientCredentialStore empty = key -> null;
    assertThrows(IllegalStateException.class, () -> client(new Queue()).openSession(empty, "s1"));

    MemoryClientCredentialStore memory = new MemoryClientCredentialStore();
    AtomicReference<String> mode = new AtomicReference<>("ok");
    ClientCredentialStore flaky =
        key -> {
          ClientCredentialLease lease = memory.acquire(key);
          return new ClientCredentialLease() {
            @Override
            public @Nullable ClientToken load() throws Exception {
              if (mode.get().equals("load")) {
                throw new IllegalStateException("load failed");
              }
              return lease.load();
            }

            @Override
            public void replace(@Nullable ClientToken token) throws Exception {
              if (mode.get().equals("replace")) {
                throw new IllegalStateException("replace failed");
              }
              lease.replace(token);
            }

            @Override
            public void close() {
              lease.close();
            }
          };
        };
    Queue queue = new Queue();
    ClientSession session = signedIn(queue, flaky, "at1");
    List<ClientEvent> events = record(session);
    mode.set("load");
    assertThrows(IllegalStateException.class, session::readToken);
    mode.set("replace");
    queue.then(200, token("at2", "rt2"));
    assertThrows(IllegalStateException.class, () -> session.refresh(null));
    assertThrows(IllegalStateException.class, session::logout);
    mode.set("ok");
    assertEquals("at1", session.readToken().accessToken().expose());
    assertEquals(2, events.size());
  }

  @Test
  void resourceRequestsRefreshOnceAndKeepTheRotation() throws Exception {
    Queue queue = new Queue();
    ClientSession session = signedIn(queue, new MemoryClientCredentialStore(), "at1");
    List<ClientEvent> events = record(session);
    queue.then(r -> HttpResponse.of(200, HttpHeaders.EMPTY, "ok"));
    assertEquals(200, session.sendResource(get(), API).status());
    assertEquals("Bearer at1", queue.sent.get(1).headers().first("Authorization").orElseThrow());
    assertTrue(events.isEmpty());

    queue
        .then(r -> invalidToken())
        .then(200, token("at2", "rt2"))
        .then(r -> HttpResponse.of(200, HttpHeaders.EMPTY, "ok"));
    assertEquals(200, session.sendResource(get(), API).status());
    assertEquals("Bearer at2", queue.sent.get(4).headers().first("Authorization").orElseThrow());
    assertInstanceOf(ClientEvent.TokenRefreshed.class, events.get(0));

    queue
        .then(r -> invalidToken())
        .then(200, token("at3", "rt3"))
        .then(r -> {
          throw new HttpTransportException(HttpTransportException.Kind.FAILED, "reset", null);
        });
    assertThrows(HttpTransportException.class, () -> session.sendResource(get(), API));
    assertEquals("rt3", session.readToken().refreshToken().expose());
    assertInstanceOf(ClientEvent.TokenRefreshed.class, events.get(1));
    assertInstanceOf(ClientEvent.Failed.class, events.get(2));

    queue.then(r -> invalidToken()).then(400, "{\"error\":\"invalid_grant\"}");
    assertThrows(UpstreamOAuth2Exception.class, () -> session.sendResource(get(), API));
    assertNull(session.token());
    assertInstanceOf(ClientEvent.LoggedOut.class, events.get(3));
    assertThrows(IllegalStateException.class, () -> session.sendResource(get(), API));
  }

  @Test
  void logoutWithoutRevocationEndpointClearsTheSession() throws Exception {
    Queue queue =
        new Queue().then(200, token("at1", "rt1")).then(200, "{\"issuer\":\"" + AS + "\"}");
    ClientSession session =
        DirectClient.builder("app")
            .issuer(AS)
            .endpoint("authorization_endpoint", AS + "/authorize")
            .endpoint("token_endpoint", AS + "/token")
            .requireAuthorizationResponseIssuer(false)
            .clock(CLOCK)
            .transport(queue)
            .build()
            .newSession();
    session.callback(returnUrl(session.authorize(AuthorizeOptions.builder(REDIRECT).build())));
    session.logout();
    assertNull(session.readToken());
    assertEquals(2, queue.sent.size());
  }

  @Test
  void logoutClearsLocallyEvenWhenRevocationFails() throws Exception {
    Queue queue = new Queue();
    ClientSession session = signedIn(queue, new MemoryClientCredentialStore(), "at1");
    List<ClientEvent> events = record(session);
    queue.then(503, "");
    assertThrows(UpstreamOAuth2Exception.class, session::logout);
    assertNull(session.readToken());
    assertEquals("token=rt1&token_type_hint=refresh_token&client_id=app", queue.body(1));
    assertEquals(
        ClientEvent.Reason.USER,
        assertInstanceOf(ClientEvent.LoggedOut.class, events.get(0)).reason());
    session.logout();
    assertEquals(2, queue.sent.size());
  }

  @Test
  void anInterruptedCommitStillLands() throws Exception {
    Queue queue = new Queue();
    ClientSession session = client(queue).newSession();
    String url = session.authorize(AuthorizeOptions.builder(REDIRECT).build());
    queue.then(r -> {
      Thread.currentThread().interrupt();
      return HttpResponse.of(
          200, HttpHeaders.of("Content-Type", "application/json"), token("at1", null));
    });
    session.callback(returnUrl(url));
    assertTrue(Thread.interrupted());
    assertEquals("at1", session.token().accessToken().expose());
  }

  @Test
  void listenersMayReenterUnsubscribeAndFail() throws Exception {
    Queue queue = new Queue();
    ClientSession session = client(queue).newSession();
    List<String> seen = new ArrayList<>();
    AtomicReference<Runnable> stop = new AtomicReference<>();
    session.subscribe(e -> {
      throw new IllegalStateException("listener bug");
    });
    stop.set(
        session.subscribe(e -> {
          seen.add("first:" + e.getClass().getSimpleName());
          stop.get().run();
          try {
            assertNull(session.readToken());
          } catch (Exception ex) {
            throw new IllegalStateException(ex);
          }
        }));
    session.subscribe(e -> seen.add("second:" + e.getClass().getSimpleName()));
    session.logout();
    session.logout();
    stop.get().run();
    assertEquals(List.of("first:LoggedOut", "second:LoggedOut", "second:LoggedOut"), seen);
    assertTrue(session.toString().startsWith("ClientSession"));
  }

  @Test
  void closingOneRegistrationDoesNotRemoveTheOther() {
    ClientEvents events = new ClientEvents();
    List<ClientEvent> seen = new ArrayList<>();
    ClientEvent event = new ClientEvent.LoggedOut(ClientEvent.Reason.USER);
    java.util.function.Consumer<ClientEvent> listener = seen::add;
    Subscription first = events.subscribe(listener);
    Subscription second = events.subscribe(listener);
    try (second) {
      events.publish(event);
      first.run();
      first.close();
      events.publish(event);
    }
    events.publish(event);
    assertEquals(List.of(event, event, event), seen);
  }

  @Test
  void eventsPublishedFromAListenerQueueBehindTheCurrentOne() {
    ClientEvents events = new ClientEvents();
    List<String> order = new ArrayList<>();
    events.subscribe(e -> {
      order.add("a:" + e);
      if (e instanceof ClientEvent.LoggedOut) {
        events.publish(new ClientEvent.Failed(new IllegalStateException("x")));
      }
    });
    events.subscribe(e -> order.add("b:" + e.getClass().getSimpleName()));
    events.publish(new ClientEvent.LoggedOut(ClientEvent.Reason.USER));
    assertEquals(4, order.size());
    assertEquals("b:LoggedOut", order.get(1));
    assertEquals("b:Failed", order.get(3));
    new ClientEvents().publish(new ClientEvent.LoggedOut(ClientEvent.Reason.USER));
  }

  @Test
  void memoryLeasesSerializeAndFenceClosedLeases() throws Exception {
    MemoryClientCredentialStore store = new MemoryClientCredentialStore();
    ClientCredentialKey key = new ClientCredentialKey("s1", AS, "app", null, null);
    ClientCredentialLease lease = store.acquire(key);
    lease.replace(bearer("at1", "rt1"));
    Thread waiter =
        Thread.ofVirtual()
            .start(() -> {
              try {
                store.acquire(key).close();
              } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
              }
            });
    waiter.join(100);
    assertTrue(waiter.isAlive());
    waiter.interrupt();
    waiter.join();
    lease.close();
    lease.close();
    assertThrows(IllegalStateException.class, lease::load);
    assertThrows(IllegalStateException.class, () -> lease.replace(null));
    try (ClientCredentialLease next = store.acquire(key)) {
      assertEquals("at1", next.load().accessToken().expose());
      next.replace(null);
    }
    try (ClientCredentialLease next = store.acquire(key)) {
      assertNull(next.load());
    }
    assertThrows(
        IllegalArgumentException.class, () -> new ClientCredentialKey("", null, "app", null, null));
    assertEquals("MemoryClientCredentialStore", store.toString());
  }

  @Test
  void theCredentialKeyPinsTheDpopKey() throws Exception {
    DpopKey key = DpopKey.generate();
    DirectClient client =
        DirectClient.builder("app")
            .issuer(AS)
            .endpoint("token_endpoint", AS + "/token")
            .dpopKey(key)
            .transport(new Queue())
            .build();
    ClientCredentialKey stored = client.credentialKey("s1");
    assertEquals(key.thumbprint(), stored.keyThumbprint());
    assertEquals(AS, stored.issuer());
    assertNotNull(stored.tokenEndpoint());
  }
}
