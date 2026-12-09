package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AuthorizationCode;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.CodeExchangeOutcome;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.ManualClock;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryTokenStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;

class MemoryTokenStoreContractTest
    implements TokenStoreContract<
        MemoryTokenStoreContractTest.App,
        MemoryTokenStoreContractTest.Person,
        MemoryTokenStore<MemoryTokenStoreContractTest.App, MemoryTokenStoreContractTest.Person>> {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));

  @Override
  public MemoryTokenStore<App, Person> newStore() {
    return MemoryTokenStore.create(
        MemoryAuthorizationCodeService.create(clock, Duration.ofMinutes(10)), clock);
  }

  @Override
  public App client(int seq) {
    return new App("client-" + seq);
  }

  @Override
  public Person user(int seq) {
    return new Person("user-" + seq);
  }

  @Override
  public Clock clock() {
    return clock;
  }

  @Override
  public void advance(Duration amount) {
    clock.advance(amount);
  }

  @Override
  public String supportedResource() {
    return "https://api.example.com/";
  }

  @Override
  public String supportedRefreshResource() {
    return "https://api.example.com/";
  }

  @Test
  void manualClockMovesOnlyForward() {
    ManualClock c = ManualClock.at(Instant.EPOCH);
    c.advance(Duration.ofSeconds(5));
    assertEquals(Instant.EPOCH.plusSeconds(5), c.instant());
    assertEquals(ZoneOffset.UTC, c.getZone());
    assertThrows(IllegalArgumentException.class, () -> c.advance(Duration.ofSeconds(-1)));
    assertEquals(c, c.withZone(ZoneOffset.UTC));
    assertThrows(
        UnsupportedOperationException.class, () -> c.withZone(java.time.ZoneId.of("Europe/Paris")));
  }

  private Token<App, Person> token(String code) {
    return Token.<App, Person>builder(Secret.of("at-" + code), client(1))
        .user(user(1))
        .code(Secret.of(code))
        .build();
  }

  @Test
  void exchangesAStoredCodeOnce() throws Exception {
    MemoryAuthorizationCodeService<App, Person> codes =
        MemoryAuthorizationCodeService.create(clock, Duration.ofMinutes(10));
    MemoryTokenStore<App, Person> store = MemoryTokenStore.create(codes, clock);
    AuthorizationCode<App, Person> code =
        AuthorizationCode.builder(
                Secret.of("c1"), clock.instant().plusSeconds(60), client(1), user(1))
            .build();
    codes.save(code);
    IssuedToken<App, Person> issued = new IssuedToken.Access<>(token("c1"));
    assertInstanceOf(CodeExchangeOutcome.Exchanged.class, store.exchangeCode("c1", code, issued));
    assertNotNull(store.getToken("at-c1"));
    assertNull(codes.get("c1"));
    assertInstanceOf(CodeExchangeOutcome.Claimed.class, store.exchangeCode("c1", code, issued));

    AuthorizationCode<App, Person> second =
        AuthorizationCode.builder(
                Secret.of("c2"), clock.instant().plusSeconds(60), client(1), user(1))
            .build();
    codes.save(second);
    RefreshToken<App, Person> refresh =
        RefreshToken.of(token("c2"), Secret.of("rt-c2")).withFamily("f2", clock.instant());
    assertInstanceOf(
        CodeExchangeOutcome.Exchanged.class,
        store.exchangeCode("c2", second, new IssuedToken.WithRefresh<>(refresh)));
    assertNotNull(store.getRefreshToken("rt-c2"));
    assertTrue(store.revokeCode("c2", null, null));
    assertNull(store.getToken("at-c2"));
  }

  @Test
  void judgesReplayGraceOnlyForTombstones() {
    MemoryTokenStore<App, Person> store = newStore();
    RefreshToken<App, Person> live =
        RefreshToken.of(token("c3"), Secret.of("rt-c3")).withFamily("f3", clock.instant());
    assertFalse(store.isWithinReplayGrace(live, Duration.ofSeconds(5)));
    store.saveRefreshToken(live);
    assertFalse(store.isWithinReplayGrace(live, Duration.ofSeconds(5)));
    assertTrue(store.revokeFamily("f3"));
    assertFalse(store.isWithinReplayGrace(live, Duration.ofSeconds(5)));
    RefreshToken<App, Person> late =
        RefreshToken.of(token("c4"), Secret.of("rt-c4")).withFamily("f3", clock.instant());
    store.saveRefreshToken(late);
    assertNull(store.getRefreshToken("rt-c4"));
    RefreshToken<App, Person> other =
        RefreshToken.of(token("c5"), Secret.of("rt-c5")).withFamily("f5", clock.instant());
    store.saveRefreshToken(other);
    assertNull(store.rotate(other, late));
  }
}
