package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.testing.ManualClock;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryTokenStore;
import com.udibo.oauth2.testing.contract.MemoryDeviceCodeExchangeContractTest.App;
import com.udibo.oauth2.testing.contract.MemoryDeviceCodeExchangeContractTest.Person;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

class MemoryTokenRotationContractTest
    implements TokenRotationContract<App, Person, MemoryTokenStore<App, Person>> {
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
