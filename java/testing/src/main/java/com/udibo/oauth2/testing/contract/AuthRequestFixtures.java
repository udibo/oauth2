package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AuthRequestRecord;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.Presence;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenStore;
import com.udibo.oauth2.User;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.jspecify.annotations.Nullable;

/** Fixtures and assertions for {@link AuthRequestStorageContract}. */
final class AuthRequestFixtures {
  private AuthRequestFixtures() {}

  /** A call made by one of several racing callers. */
  @FunctionalInterface
  interface RaceCall<T extends @Nullable Object> {
    T call(int index) throws Exception;
  }

  static AuthRequestRecord record(Clock clock) {
    return record(clock, "verifier-1");
  }

  static AuthRequestRecord record(Clock clock, String verifier) {
    return new AuthRequestRecord(
        Secret.of(verifier),
        "/dashboard",
        "openid profile",
        Presence.of(300L),
        true,
        Secret.of("session-1"),
        clock.instant());
  }

  static String verifier(@Nullable AuthRequestRecord record) {
    assertNotNull(record, "the record is missing");
    return record.codeVerifier().expose();
  }

  static void assertSameRecord(
      AuthRequestRecord expected, @Nullable AuthRequestRecord actual, String message) {
    assertNotNull(actual, message + ": the record is missing");
    assertTrue(
        expected.sameAs(actual),
        () ->
            message
                + ": fields differ (returnTo "
                + actual.returnTo()
                + ", scope "
                + actual.scope()
                + ", maxAge "
                + actual.maxAge()
                + ", scopeForwarded "
                + actual.scopeForwarded()
                + ", createdAt "
                + actual.createdAt()
                + ", secrets match "
                + (Secret.same(expected.codeVerifier(), actual.codeVerifier())
                    && Secret.same(expected.replacesSession(), actual.replacesSession()))
                + ")");
  }

  /** Starts every caller, releases them together and returns their results in order. */
  static <T extends @Nullable Object> List<T> race(int callers, RaceCall<T> call) throws Exception {
    CountDownLatch ready = new CountDownLatch(callers);
    CountDownLatch go = new CountDownLatch(1);
    List<Races.Caller<T>> started = new ArrayList<>();
    for (int i = 0; i < callers; i++) {
      int index = i;
      started.add(
          Races.start(() -> {
            ready.countDown();
            go.await();
            return call.call(index);
          }));
    }
    ready.await(10, TimeUnit.SECONDS);
    go.countDown();
    List<T> results = new ArrayList<>();
    for (Races.Caller<T> caller : started) {
      try {
        results.add(caller.result().get(10, TimeUnit.SECONDS));
      } catch (ExecutionException e) {
        Throwable cause = e.getCause();
        if (cause instanceof Exception exception) {
          throw exception;
        }
        throw e;
      } catch (TimeoutException e) {
        throw new AssertionError("a racing caller did not finish", e);
      }
    }
    return results;
  }

  static <T> List<T> winners(List<@Nullable T> results) {
    List<T> winners = new ArrayList<>();
    for (T result : results) {
      if (result != null) {
        winners.add(result);
      }
    }
    return winners;
  }

  static <TClient extends Client, TUser extends User> List<String> live(
      TokenStore<TClient, TUser> store, List<Token<TClient, TUser>> tokens) throws Exception {
    List<String> found = new ArrayList<>();
    for (Token<TClient, TUser> token : tokens) {
      if (store.getToken(token.accessToken().expose()) != null) {
        found.add(token.accessToken().expose());
      }
    }
    return found;
  }

  static String accessOf(@Nullable Token<?, ?> token) {
    return token == null ? "none" : token.accessToken().expose();
  }
}
