package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.identity.ListableSessionService;
import com.udibo.oauth2.identity.SessionSummary;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code listable-session-service} contract suite ({@code
 * conformance/contracts/listable-session-service.yaml}). Implement it in a test class whose {@link
 * #newFixture()} builds a fresh fixture over empty storage. A {@link SessionSummary} is a record of
 * display fields only, so the TypeScript check that rows carry no secret fields holds by type.
 */
public interface ListableSessionServiceContract {
  /**
   * A fresh fixture for one test.
   *
   * @return the fixture
   * @throws Exception when it cannot be built
   */
  SessionServiceFixture<? extends ListableSessionService> newFixture() throws Exception;

  /**
   * The clock the seeded rows are stamped from. The system clock by default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  private static List<String> ids(List<SessionSummary> rows) {
    return rows.stream().map(SessionSummary::id).toList();
  }

  /**
   * Returns an empty list for a user without live sessions.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Returns an empty list for a user without live sessions"
          + " [contract:listable-session-service/returns-empty-list-user-without]")
  default void returnsEmptyListUserWithout() throws Exception {
    SessionServiceFixture<? extends ListableSessionService> fixture = newFixture();
    try {
      assertNotEquals(fixture.userId(), fixture.otherUserId(), "fixture owners must differ");
      assertEquals(List.of(), fixture.service().listByUser(fixture.userId()));
    } finally {
      fixture.dispose();
    }
  }

  /**
   * Lists only the owner's live sessions in most-recently-active order.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Lists only the owner's live sessions in most-recently-active order"
          + " [contract:listable-session-service/lists-only-owners-live-sessions]")
  default void listsOnlyOwnersLiveSessions() throws Exception {
    SessionServiceFixture<? extends ListableSessionService> fixture = newFixture();
    try {
      Clock clock = clock();
      Instant now = clock.instant();
      SessionSummary oldest = RevocableSessionServiceContract.summary(clock, fixture.sessionId(1));
      SessionSummary newest =
          new SessionSummary(
              fixture.sessionId(2),
              now.minusSeconds(60),
              now.minusSeconds(1),
              "contract-browser",
              "Example City, US");
      SessionSummary middle =
          new SessionSummary(fixture.sessionId(3), now.minusSeconds(60), now.minusSeconds(2));
      for (SessionSummary row : List.of(oldest, newest, middle)) {
        fixture.addSession(fixture.userId(), row, SessionServiceFixture.State.LIVE);
      }
      SessionServiceFixture.State[] ended = {
        SessionServiceFixture.State.REVOKED,
        SessionServiceFixture.State.EXPIRED,
        SessionServiceFixture.State.IDLE_TIMED_OUT
      };
      for (int i = 0; i < ended.length; i++) {
        fixture.addSession(
            fixture.userId(),
            RevocableSessionServiceContract.summary(clock, fixture.sessionId(i + 5)),
            ended[i]);
      }
      fixture.addSession(
          fixture.otherUserId(),
          RevocableSessionServiceContract.summary(clock, fixture.sessionId(4)),
          SessionServiceFixture.State.LIVE);
      List<SessionSummary> rows = fixture.service().listByUser(fixture.userId());
      assertEquals(
          List.of(fixture.sessionId(2), fixture.sessionId(3), fixture.sessionId(1)),
          ids(rows),
          "lists must exclude foreign and ended sessions and sort by last activity");
      List<SessionSummary> expected = List.of(newest, middle, oldest);
      for (int i = 0; i < expected.size(); i++) {
        SessionSummary row = rows.get(i);
        SessionSummary want = expected.get(i);
        assertEquals(want.createdAt(), row.createdAt());
        assertEquals(want.lastSeenAt(), row.lastSeenAt());
        if (row.userAgent() != null) {
          assertEquals(want.userAgent(), row.userAgent());
        }
        if (row.location() != null) {
          assertEquals(want.location(), row.location());
        }
      }
      assertEquals(
          List.of(fixture.sessionId(4)), ids(fixture.service().listByUser(fixture.otherUserId())));
    } finally {
      fixture.dispose();
    }
  }

  /**
   * Removes revoked sessions from the authoritative list immediately.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Removes revoked sessions from the authoritative list immediately"
          + " [contract:listable-session-service/removes-revoked-sessions-from-authoritative]")
  default void removesRevokedSessionsFromAuthoritative() throws Exception {
    SessionServiceFixture<? extends ListableSessionService> fixture = newFixture();
    try {
      Clock clock = clock();
      fixture.addSession(
          fixture.userId(),
          RevocableSessionServiceContract.summary(clock, fixture.sessionId(1)),
          SessionServiceFixture.State.LIVE);
      fixture.addSession(
          fixture.userId(),
          RevocableSessionServiceContract.summary(clock, fixture.sessionId(2)),
          SessionServiceFixture.State.LIVE);
      fixture.addSession(
          fixture.otherUserId(),
          RevocableSessionServiceContract.summary(clock, fixture.sessionId(4)),
          SessionServiceFixture.State.LIVE);
      ListableSessionService service = fixture.service();
      assertEquals(1, service.revokeOthers(fixture.userId(), fixture.sessionId(1)));
      assertEquals(List.of(fixture.sessionId(1)), ids(service.listByUser(fixture.userId())));
      assertFalse(fixture.isLive(fixture.sessionId(2)));
      assertEquals(1, service.revokeAllByUser(fixture.userId()));
      assertTrue(service.listByUser(fixture.userId()).isEmpty());
      assertEquals(List.of(fixture.sessionId(4)), ids(service.listByUser(fixture.otherUserId())));
    } finally {
      fixture.dispose();
    }
  }
}
