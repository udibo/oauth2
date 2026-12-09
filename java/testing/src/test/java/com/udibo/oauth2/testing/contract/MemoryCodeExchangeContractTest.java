package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.ManualClock;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryTokenStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

class MemoryCodeExchangeContractTest
    implements CodeExchangeContract<
        MemoryCodeExchangeContractTest.App,
        MemoryCodeExchangeContractTest.Person,
        MemoryTokenStore<
            MemoryCodeExchangeContractTest.App, MemoryCodeExchangeContractTest.Person>> {
  /** A client whose id fails to read when poisoned, so a store cannot persist its token. */
  record App(String name, boolean poisoned) implements Client {
    @Override
    public String id() {
      if (poisoned) {
        throw new IllegalStateException("forced persistence failure");
      }
      return name;
    }
  }

  record Person(String id) implements User {}

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));

  @Override
  public CodeExchangeContractServices<App, Person, MemoryTokenStore<App, Person>> newServices(
      CodeExchangeBarriers barriers) {
    MemoryAuthorizationCodeService<App, Person> codes =
        MemoryAuthorizationCodeService.create(clock, Duration.ofMinutes(10));
    return new CodeExchangeContractServices<>(codes, MemoryTokenStore.create(codes, clock));
  }

  @Override
  public App client(int seq) {
    return new App("client-" + seq, false);
  }

  @Override
  public Person user(int seq) {
    return new Person("u" + seq);
  }

  @Override
  public boolean exchangeAwaitsBarrier() {
    return false;
  }

  @Override
  public String supportedResource() {
    return "https://api.example.test/";
  }

  @Override
  public Clock clock() {
    return clock;
  }

  @Override
  public Token<App, Person> unpersistable(Token<App, Person> token) {
    return token.toBuilder().client(new App("client-1", true)).build();
  }
}
