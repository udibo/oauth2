package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.CreatedToken;
import com.udibo.oauth2.identity.ResolvedToken;
import com.udibo.oauth2.identity.TokenFlowRecord;
import com.udibo.oauth2.identity.TokenFlowService;
import com.udibo.oauth2.identity.TokenPurpose;
import com.udibo.oauth2.identity.TokenStatus;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class TokenFlowServiceTest {
  private static final String RESET = TokenPurpose.PASSWORD_RESET;
  private static final Duration TTL = Duration.ofMinutes(15);

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryTokenFlowStore store = new MemoryTokenFlowStore();
  private final TokenFlowService flows = new TokenFlowService(store, clock);

  @Test
  void mintsAHighEntropyTokenAndStoresOnlyItsHash() throws Exception {
    CreatedToken created = flows.create(RESET, "u1", Map.of("email", "a@b.co"), TTL, false);
    assertEquals(43, created.token().expose().length());
    assertEquals(clock.instant().plus(TTL), created.expiresAt());
    assertTrue(store.get(created.token().expose()).isEmpty());
    assertEquals(
        new TokenStatus.Valid("u1", Map.of("email", "a@b.co")),
        flows.inspect(RESET, created.token().expose()));
    assertNotEquals(
        created.token().expose(), flows.create(RESET, "u1", null, TTL, false).token().expose());
  }

  @Test
  void validatesWithoutSpendingAndConsumesOnce() throws Exception {
    String token = flows.create(RESET, "u1", null, TTL, false).token().expose();
    assertEquals(Optional.of(new ResolvedToken("u1", null)), flows.validate(RESET, token));
    assertEquals(Optional.of(new ResolvedToken("u1", null)), flows.consume(RESET, token));
    assertEquals(Optional.empty(), flows.consume(RESET, token));
    assertEquals(Optional.empty(), flows.validate(RESET, token));
    assertEquals(new TokenStatus.Consumed(), flows.inspect(RESET, token));
    assertEquals("consumed", flows.inspect(RESET, token).status());
  }

  @Test
  void reportsExpiredAndWrongPurposeTokens() throws Exception {
    String token = flows.create(RESET, "u1", null, TTL, false).token().expose();
    assertEquals(new TokenStatus.Invalid(), flows.inspect(TokenPurpose.SIGN_IN, token));
    assertEquals(Optional.empty(), flows.consume(TokenPurpose.SIGN_IN, token));
    clock.advance(TTL);
    assertEquals(new TokenStatus.Expired(), flows.inspect(RESET, token));
    assertEquals("expired", flows.inspect(RESET, token).status());
    assertEquals(Optional.empty(), flows.consume(RESET, token));
  }

  @Test
  void treatsMissingUnknownAndPlaceholderTokensAsInvalid() throws Exception {
    assertEquals(new TokenStatus.Invalid(), flows.inspect(RESET, null));
    assertEquals(new TokenStatus.Invalid(), flows.inspect(RESET, Secret.PLACEHOLDER));
    assertEquals("invalid", flows.inspect(RESET, "nope").status());
    assertEquals(Optional.empty(), flows.consume(RESET, null));
    assertEquals(Optional.empty(), flows.consume(RESET, Secret.PLACEHOLDER));
    assertEquals(Optional.empty(), flows.validate(RESET, "nope"));
  }

  @Test
  void invalidateExistingLeavesOnlyTheNewestTokenPending() throws Exception {
    String first = flows.create(RESET, "u1", null, TTL, true).token().expose();
    String other = flows.create(RESET, "u2", null, TTL, true).token().expose();
    String second = flows.create(RESET, "u1", null, TTL, true).token().expose();
    assertEquals(new TokenStatus.Invalid(), flows.inspect(RESET, first));
    assertEquals("valid", flows.inspect(RESET, second).status());
    assertEquals("valid", flows.inspect(RESET, other).status());
    flows.invalidate(RESET, "u1");
    assertEquals(new TokenStatus.Invalid(), flows.inspect(RESET, second));
    assertEquals("valid", flows.inspect(RESET, other).status());
  }

  @Test
  void loseAConsumeRaceToAConcurrentClaim() throws Exception {
    String token = flows.create(RESET, "u1", null, TTL, false).token().expose();
    TokenFlowService racing =
        new TokenFlowService(
            new com.udibo.oauth2.identity.TokenFlowStore() {
              @Override
              public void save(TokenFlowRecord record) {
                store.save(record);
              }

              @Override
              public Optional<TokenFlowRecord> get(String tokenHash) {
                Optional<TokenFlowRecord> found = store.get(tokenHash);
                store.markConsumed(tokenHash, clock.instant());
                return found;
              }

              @Override
              public boolean markConsumed(String tokenHash, Instant consumedAt) {
                return store.markConsumed(tokenHash, consumedAt);
              }

              @Override
              public void deleteBySubject(String purpose, String subject) {
                store.deleteBySubject(purpose, subject);
              }

              @Override
              public void replacePending(TokenFlowRecord record) {
                store.replacePending(record);
              }
            },
            clock);
    assertEquals(Optional.empty(), racing.consume(RESET, token));
  }

  @Test
  void recordsCopyAndCheckTheirData() {
    Map<String, Object> data = new HashMap<>();
    data.put("email", "a@b.co");
    Instant now = clock.instant();
    TokenFlowRecord record = new TokenFlowRecord("h", RESET, "u1", data, now, null, now);
    data.put("email", "changed");
    assertEquals("a@b.co", record.data().get("email"));
    assertThrows(UnsupportedOperationException.class, () -> record.data().put("x", "y"));
    Map<String, Object> withNull = new HashMap<>();
    withNull.put("k", null);
    assertThrows(
        NullPointerException.class,
        () -> new TokenFlowRecord("h", RESET, "u1", withNull, now, null, now));
    assertThrows(
        IllegalArgumentException.class,
        () -> flows.create(RESET, "u1", null, Duration.ZERO, false));
    assertThrows(NullPointerException.class, () -> new TokenFlowService(null));
  }
}
