package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.DeviceAuthorization;
import com.udibo.oauth2.DeviceAuthorizationKey;
import com.udibo.oauth2.DeviceAuthorizationService;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.ManualClock;
import com.udibo.oauth2.testing.MemoryDeviceAuthorizationService;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;

class MemoryDeviceAuthorizationServiceContractTest
    implements DeviceAuthorizationServiceContract<
        MemoryDeviceAuthorizationServiceContractTest.App,
        MemoryDeviceAuthorizationServiceContractTest.Person> {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));

  @Override
  public DeviceAuthorizationService<App, Person> newService() {
    return MemoryDeviceAuthorizationService.create(
        clock, DeviceAuthorizationService.DEFAULT_LIFETIME, Duration.ofSeconds(5));
  }

  @Override
  public App client() {
    return new App("client-1");
  }

  @Override
  public Person user() {
    return new Person("u1");
  }

  @Override
  public Person otherUser() {
    return new Person("u2");
  }

  @Override
  public Clock clock() {
    return clock;
  }

  @Test
  void defaultsAndArgumentChecks() throws Exception {
    MemoryDeviceAuthorizationService<App, Person> service =
        MemoryDeviceAuthorizationService.create();
    assertEquals(Duration.ofMinutes(30), service.lifetime());
    assertEquals(Duration.ofSeconds(5), service.interval());
    assertTrue(service.generateUserCode(client(), null).matches("[B-Z2-9]{4}-[B-Z2-9]{4}"));
    assertThrows(
        IllegalArgumentException.class,
        () -> MemoryDeviceAuthorizationService.create(clock, Duration.ZERO, Duration.ZERO));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            MemoryDeviceAuthorizationService.create(
                clock, Duration.ofMinutes(1), Duration.ofSeconds(-1)));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            DeviceAuthorization.builder(
                    Secret.of("d"),
                    Secret.of("u"),
                    clock.instant(),
                    client(),
                    Duration.ofSeconds(-1))
                .build());
    assertThrows(
        IllegalStateException.class,
        () ->
            service.updateLastPolled(
                new DeviceAuthorizationKey.DeviceCode(Secret.of("x")), Duration.ZERO));
  }

  @Test
  void approveNarrowsTheScopeAndKeysFollowTheCodeTheRecordCarries() throws Exception {
    DeviceAuthorizationService<App, Person> service = newService();
    DeviceAuthorization<App, Person> auth =
        service.save(
            DeviceAuthorization.<App, Person>builder(
                    Secret.of("dev"),
                    Secret.of("USER-CODE"),
                    service.expiresAt(client(), null),
                    client(),
                    service.interval())
                .scope(Scope.of("a", "b"))
                .build());
    assertInstanceOf(DeviceAuthorizationKey.DeviceCode.class, DeviceAuthorizationKey.of(auth));
    DeviceAuthorization<App, Person> byUser = service.getByUserCode("USER-CODE");
    assertNotNull(byUser);
    assertTrue(byUser.deviceCode().isEmpty());
    assertInstanceOf(DeviceAuthorizationKey.UserCode.class, DeviceAuthorizationKey.of(byUser));
    DeviceAuthorization<App, Person> approved =
        service.approve(DeviceAuthorizationKey.of(byUser), user(), Scope.of("a"));
    assertEquals(Scope.of("a"), approved.scope());
    DeviceAuthorization<App, Person> copy = approved.toBuilder().build();
    assertEquals(approved, copy);
    assertFalse(copy.toString().contains("USER-CODE"));
    clock.advance(Duration.ofHours(1));
    assertTrue(service.revoke(new DeviceAuthorizationKey.DeviceCode(Secret.of("dev"))));
  }
}
