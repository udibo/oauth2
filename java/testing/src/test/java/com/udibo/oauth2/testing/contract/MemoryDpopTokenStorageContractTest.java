package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.TokenStore;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.ManualClock;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryTokenStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

class MemoryDpopTokenStorageContractTest
    implements DpopTokenStorageContract<
        MemoryDpopTokenStorageContractTest.App, MemoryDpopTokenStorageContractTest.Person> {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));

  @Override
  public TokenStore<App, Person> newStore() {
    return MemoryTokenStore.create(
        MemoryAuthorizationCodeService.create(clock, Duration.ofMinutes(10)), clock);
  }

  @Override
  public App client() {
    return new App("dpop-client");
  }

  @Override
  public Person user() {
    return new Person("dpop-user");
  }

  @Override
  public Clock clock() {
    return clock;
  }
}
