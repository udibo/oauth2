package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.ManualClock;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryTokenStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

class MemoryTokenRotationContractTest
    implements TokenRotationContract<
        MemoryTokenRotationContractTest.App,
        MemoryTokenRotationContractTest.Person,
        MemoryTokenStore<
            MemoryTokenRotationContractTest.App, MemoryTokenRotationContractTest.Person>> {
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
  public MemoryTokenStore<App, Person> newStore(TokenRotationBarriers barriers) {
    return MemoryTokenStore.create(
        MemoryAuthorizationCodeService.create(clock, Duration.ofMinutes(10)), clock);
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
  public boolean rotateAwaitsBarrier() {
    return false;
  }

  @Override
  public Clock clock() {
    return clock;
  }

  @Override
  public RefreshToken<App, Person> unpersistable(RefreshToken<App, Person> member) {
    return member.withToken(
        member.token().toBuilder()
            .client(new App("client-1", true))
            .code(Secret.of("unpersistable"))
            .build());
  }
}
