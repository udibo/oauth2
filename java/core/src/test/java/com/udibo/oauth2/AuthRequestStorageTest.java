package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;

class AuthRequestStorageTest {
  private static final Instant T0 = Instant.parse("2026-01-01T00:00:00Z");

  private static AuthRequestRecord at(Instant createdAt) {
    return AuthRequestRecord.of(Secret.of("verifier"), createdAt);
  }

  private static MemoryAuthRequestStorage store(Instant now, int maxEntries) {
    return MemoryAuthRequestStorage.builder()
        .clock(Clock.fixed(now, ZoneOffset.UTC))
        .maxEntries(maxEntries)
        .build();
  }

  @Test
  void recordChecksItsFields() {
    assertThrows(
        IllegalArgumentException.class,
        () -> new AuthRequestRecord(Secret.of("v"), null, null, Presence.of(-1L), null, null, T0));
    AuthRequestRecord record = at(T0);
    assertEquals(T0.plus(Duration.ofMinutes(10)), record.expiresAt());
    assertTrue(record.isLive(T0));
    assertFalse(record.isLive(T0.minusSeconds(1)), "a record from the future is not live");
    assertFalse(record.isLive(record.expiresAt()));
    assertFalse(record.toString().contains("verifier"), record.toString());
  }

  @Test
  void sameAsComparesEveryField() {
    AuthRequestRecord full =
        new AuthRequestRecord(
            Secret.of("v"), "/r", "openid", Presence.of(5L), true, Secret.of("s"), T0);
    assertTrue(
        full.sameAs(
            new AuthRequestRecord(
                Secret.of("v"), "/r", "openid", Presence.of(5L), true, Secret.of("s"), T0)));
    assertFalse(full.sameAs(at(T0)));
    assertFalse(at(T0).sameAs(at(T0.plusSeconds(1))));
    assertFalse(
        at(T0)
            .sameAs(
                new AuthRequestRecord(
                    Secret.of("verifier"), null, null, Presence.ofNull(), null, null, T0)));
  }

  @Test
  void evictsExpiredRecordsBeforeLiveOnes() {
    MemoryAuthRequestStorage store = store(T0, 2);
    store.set("old", at(T0.minus(Duration.ofHours(1))));
    store.set("live", at(T0));
    store.set("new", at(T0));
    assertNotNull(store.get("live"), "the expired record goes first");
    assertNotNull(store.get("new"));
    assertNull(store.get("old"));
  }

  @Test
  void evictsTheOldestWrittenRecordWhenFull() {
    MemoryAuthRequestStorage store = store(T0, 2);
    store.set("a", at(T0));
    store.set("b", at(T0));
    store.set("a", at(T0));
    store.set("c", at(T0));
    assertNull(store.get("b"), "rewriting a record makes it the newest");
    assertNotNull(store.get("a"));
    assertNotNull(store.get("c"));
  }

  @Test
  void getAndTakeRemoveAnExpiredRecord() {
    MemoryAuthRequestStorage store = store(T0, 10);
    store.set("get", at(T0.minus(Duration.ofMinutes(10))));
    store.set("take", at(T0.minus(Duration.ofMinutes(10))));
    assertNull(store.get("get"));
    assertNull(store.take("take"));
    store.set("future", at(T0.plusSeconds(60)));
    assertNull(store.get("future"), "a record from the future is not redeemable");
  }

  @Test
  void refusesBadInput() {
    assertThrows(IllegalArgumentException.class, () -> store(T0, 0));
    MemoryAuthRequestStorage store = MemoryAuthRequestStorage.create();
    assertThrows(IllegalArgumentException.class, () -> store.set("", at(T0)));
    store.delete("missing");
    store.clear();
  }
}
