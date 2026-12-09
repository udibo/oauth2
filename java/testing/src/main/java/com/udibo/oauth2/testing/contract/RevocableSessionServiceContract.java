package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.identity.RevocableSessionService;
import com.udibo.oauth2.identity.SessionSummary;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code revocable-session-service} contract suite ({@code
 * conformance/contracts/revocable-session-service.yaml}). Implement it in a test class whose {@link
 * #newFixture()} builds a fresh fixture over empty storage.
 */
public interface RevocableSessionServiceContract {
  /**
   * A fresh fixture for one test.
   *
   * @return the fixture
   * @throws Exception when it cannot be built
   */
  SessionServiceFixture<? extends RevocableSessionService> newFixture() throws Exception;

  /**
   * The clock the seeded rows are stamped from. The system clock by default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  /**
   * A display row for a seeded session, active 30 seconds ago.
   *
   * @param clock the clock
   * @param id the session id
   * @return the row
   */
  static SessionSummary summary(Clock clock, String id) {
    Instant now = clock.instant();
    return new SessionSummary(id, now.minusSeconds(60), now.minusSeconds(30));
  }

  private static void seed(SessionServiceFixture<?> fixture, Clock clock) throws Exception {
    for (int i = 1; i <= 3; i++) {
      fixture.addSession(
          fixture.userId(), summary(clock, fixture.sessionId(i)), SessionServiceFixture.State.LIVE);
    }
    fixture.addSession(
        fixture.otherUserId(),
        summary(clock, fixture.sessionId(4)),
        SessionServiceFixture.State.LIVE);
  }

  private static void assertOwnRevokedOtherLive(SessionServiceFixture<?> fixture) throws Exception {
    for (int i = 1; i <= 3; i++) {
      assertFalse(fixture.isLive(fixture.sessionId(i)), "session " + i + " should be revoked");
    }
    assertTrue(fixture.isLive(fixture.sessionId(4)), "another user's session stays live");
  }

  /**
   * Reports zero for users without sessions.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Reports zero for users without sessions"
          + " [contract:revocable-session-service/reports-zero-users-without-sessions]")
  default void reportsZeroUsersWithoutSessions() throws Exception {
    SessionServiceFixture<? extends RevocableSessionService> fixture = newFixture();
    try {
      assertNotEquals(fixture.userId(), fixture.otherUserId(), "fixture owners must differ");
      assertEquals(0, fixture.service().revokeAllByUser(fixture.userId()));
      assertEquals(0, fixture.service().revokeOthers(fixture.userId(), fixture.sessionId(99)));
    } finally {
      fixture.dispose();
    }
  }

  /**
   * Revokes all of the selected user's sessions immediately and only once.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Revokes all of the selected user's sessions immediately and only once"
          + " [contract:revocable-session-service/revokes-all-selected-users-sessions]")
  default void revokesAllSelectedUsersSessions() throws Exception {
    SessionServiceFixture<? extends RevocableSessionService> fixture = newFixture();
    try {
      seed(fixture, clock());
      assertEquals(3, fixture.service().revokeAllByUser(fixture.userId()));
      assertOwnRevokedOtherLive(fixture);
      assertEquals(0, fixture.service().revokeAllByUser(fixture.userId()));
    } finally {
      fixture.dispose();
    }
  }

  /**
   * Keeps only the selected current session and preserves another user's sessions.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Keeps only the selected current session and preserves another user's sessions"
          + " [contract:revocable-session-service/keeps-only-selected-current-session]")
  default void keepsOnlySelectedCurrentSession() throws Exception {
    SessionServiceFixture<? extends RevocableSessionService> fixture = newFixture();
    try {
      seed(fixture, clock());
      assertEquals(2, fixture.service().revokeOthers(fixture.userId(), fixture.sessionId(2)));
      assertFalse(fixture.isLive(fixture.sessionId(1)));
      assertFalse(fixture.isLive(fixture.sessionId(3)));
      assertTrue(fixture.isLive(fixture.sessionId(2)));
      assertTrue(fixture.isLive(fixture.sessionId(4)));
      assertEquals(0, fixture.service().revokeOthers(fixture.userId(), fixture.sessionId(2)));
    } finally {
      fixture.dispose();
    }
  }

  /**
   * A foreign keepSessionId cannot exempt the selected user's sessions.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "A foreign keepSessionId cannot exempt the selected user's sessions"
          + " [contract:revocable-session-service/foreign-keepsessionid-cannot-exempt-selected]")
  default void foreignKeepSessionIdCannotExemptSelected() throws Exception {
    SessionServiceFixture<? extends RevocableSessionService> fixture = newFixture();
    try {
      seed(fixture, clock());
      assertEquals(3, fixture.service().revokeOthers(fixture.userId(), fixture.sessionId(4)));
      assertOwnRevokedOtherLive(fixture);
    } finally {
      fixture.dispose();
    }
  }

  /**
   * Does not double-count concurrent revocations.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Does not double-count concurrent revocations"
          + " [contract:revocable-session-service/does-not-double-count-concurrent]")
  default void doesNotDoubleCountConcurrent() throws Exception {
    SessionServiceFixture<? extends RevocableSessionService> fixture = newFixture();
    try {
      seed(fixture, clock());
      RevocableSessionService service = fixture.service();
      String user = fixture.userId();
      List<Integer> counts = AuthRequestFixtures.race(8, i -> service.revokeAllByUser(user));
      assertEquals(
          3,
          counts.stream().mapToInt(Integer::intValue).sum(),
          "concurrent revocation counts must not count a live session twice");
      assertOwnRevokedOtherLive(fixture);
    } finally {
      fixture.dispose();
    }
  }
}
