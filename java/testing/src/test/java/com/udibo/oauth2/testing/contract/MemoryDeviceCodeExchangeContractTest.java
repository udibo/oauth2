package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.ManualClock;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryDeviceAuthorizationService;
import com.udibo.oauth2.testing.MemoryTokenStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

class MemoryDeviceCodeExchangeContractTest
    implements DeviceCodeExchangeContract<
        MemoryDeviceCodeExchangeContractTest.App,
        MemoryDeviceCodeExchangeContractTest.Person,
        MemoryTokenStore<
            MemoryDeviceCodeExchangeContractTest.App,
            MemoryDeviceCodeExchangeContractTest.Person>> {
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
  public DeviceCodeExchangeContractServices<App, Person, MemoryTokenStore<App, Person>> newServices(
      DeviceCodeExchangeBarriers barriers) {
    MemoryDeviceAuthorizationService<App, Person> devices =
        MemoryDeviceAuthorizationService.create(
            clock, Duration.ofMinutes(30), Duration.ofSeconds(5));
    return new DeviceCodeExchangeContractServices<>(
        devices,
        MemoryTokenStore.create(
            MemoryAuthorizationCodeService.create(clock, Duration.ofMinutes(10)), devices, clock));
  }

  @Override
  public App client() {
    return new App("client-1", false);
  }

  @Override
  public Person user() {
    return new Person("u1");
  }

  @Override
  public boolean exchangeAwaitsBarrier() {
    return false;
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
