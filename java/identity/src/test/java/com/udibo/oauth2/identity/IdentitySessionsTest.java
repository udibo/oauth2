package com.udibo.oauth2.identity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;

class IdentitySessionsTest {
  private static final Instant NOW = Instant.parse("2026-01-01T00:10:00Z");
  private static final Duration FIVE = Duration.ofMinutes(5);

  @Test
  void isRecentWithinTheWindowEitherSideOfNow() {
    assertTrue(IdentitySessions.isRecentlyAuthenticated(NOW, FIVE, NOW));
    assertTrue(IdentitySessions.isRecentlyAuthenticated(NOW.minus(FIVE), FIVE, NOW));
    assertFalse(
        IdentitySessions.isRecentlyAuthenticated(NOW.minus(FIVE).minusMillis(1), FIVE, NOW));
    assertTrue(IdentitySessions.isRecentlyAuthenticated(NOW.plus(FIVE), FIVE, NOW));
    assertFalse(
        IdentitySessions.isRecentlyAuthenticated(NOW.plus(Duration.ofDays(365)), FIVE, NOW));
  }

  @Test
  void anUnknownTimeIsNeverRecent() {
    assertFalse(IdentitySessions.isRecentlyAuthenticated(null, FIVE, NOW));
    assertFalse(IdentitySessions.isRecentlyAuthenticated(Instant.EPOCH, FIVE, Instant.EPOCH));
    assertFalse(
        IdentitySessions.isRecentlyAuthenticated(
            Instant.EPOCH.minusSeconds(1), FIVE, Instant.EPOCH));
  }

  @Test
  void supportsListingOnlyForAListableService() {
    RevocableSessionService revoking =
        new RevocableSessionService() {
          @Override
          public int revokeAllByUser(String userId) {
            return 0;
          }

          @Override
          public int revokeOthers(String userId, String keepSessionId) {
            return 0;
          }
        };
    ListableSessionService listing =
        new ListableSessionService() {
          @Override
          public List<SessionSummary> listByUser(String userId) {
            return List.of();
          }

          @Override
          public int revokeAllByUser(String userId) {
            return 0;
          }

          @Override
          public int revokeOthers(String userId, String keepSessionId) {
            return 0;
          }
        };
    assertFalse(IdentitySessions.supportsListing(revoking));
    assertTrue(IdentitySessions.supportsListing(listing));
  }

  @Test
  void summariesNeedTheirTimes() {
    SessionSummary row = new SessionSummary("s", NOW, NOW);
    assertNull(row.userAgent());
    assertNull(row.location());
    assertEquals("s", row.id());
    assertThrows(NullPointerException.class, () -> new SessionSummary("s", NOW, null));
  }
}
