package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.ManualClock;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryTokenStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/** Runs every rotation case, held ones and handles included, against a store that can be held. */
class FamilyLockedTokenRotationContractTest
    implements TokenRotationContract<
        FamilyLockedTokenRotationContractTest.App,
        FamilyLockedTokenRotationContractTest.Person,
        FamilyLockedTokenStore<
            FamilyLockedTokenRotationContractTest.App,
            FamilyLockedTokenRotationContractTest.Person>> {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));

  @Override
  public FamilyLockedTokenStore<App, Person> newStore(TokenRotationBarriers barriers) {
    MemoryAuthorizationCodeService<App, Person> codes =
        MemoryAuthorizationCodeService.create(clock, Duration.ofMinutes(10));
    return new FamilyLockedTokenStore<>(
        MemoryTokenStore.create(codes, clock), codes, barriers, () -> {});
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
  public FamilyLockedTokenStore<App, Person> openHandle(FamilyLockedTokenStore<App, Person> store) {
    return store.handle();
  }
}
