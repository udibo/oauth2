package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.TokenStore;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.ManualClock;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryTokenStore;
import java.time.Clock;
import java.time.Instant;

class MemoryTokenExchangeContractTest
    implements TokenExchangeContract<
        MemoryTokenExchangeContractTest.App, MemoryTokenExchangeContractTest.Person> {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));

  @Override
  public TokenStore<App, Person> newStore() {
    return MemoryTokenStore.create(MemoryAuthorizationCodeService.create(), clock);
  }

  @Override
  public App client(String id) {
    return new App(id);
  }

  @Override
  public Person user() {
    return new Person("exchange-user");
  }

  @Override
  public Clock clock() {
    return clock;
  }
}
