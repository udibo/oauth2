package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.ManualClock;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryTokenStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * Runs every code-exchange case, held ones and handles included, against a store that can be held.
 */
class FamilyLockedCodeExchangeContractTest
    implements CodeExchangeContract<
        FamilyLockedCodeExchangeContractTest.App,
        FamilyLockedCodeExchangeContractTest.Person,
        FamilyLockedTokenStore<
            FamilyLockedCodeExchangeContractTest.App,
            FamilyLockedCodeExchangeContractTest.Person>> {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));

  @Override
  public CodeExchangeContractServices<App, Person, FamilyLockedTokenStore<App, Person>> newServices(
      CodeExchangeBarriers barriers) {
    MemoryAuthorizationCodeService<App, Person> codes =
        MemoryAuthorizationCodeService.create(clock, Duration.ofMinutes(10));
    return new CodeExchangeContractServices<>(
        codes,
        new FamilyLockedTokenStore<>(
            MemoryTokenStore.create(codes, clock), codes, () -> {}, barriers));
  }

  @Override
  public App client(int seq) {
    return new App("client-" + seq);
  }

  @Override
  public Person user(int seq) {
    return new Person("u" + seq);
  }

  @Override
  public Clock clock() {
    return clock;
  }

  @Override
  public CodeExchangeContractServices<App, Person, FamilyLockedTokenStore<App, Person>> openHandle(
      CodeExchangeContractServices<App, Person, FamilyLockedTokenStore<App, Person>> services) {
    return new CodeExchangeContractServices<>(
        services.authorizationCodeService(), services.tokenService().handle());
  }
}
