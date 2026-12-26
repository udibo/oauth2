package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AuthorizationCode;
import com.udibo.oauth2.AuthorizationCodeService;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;

class MemoryAuthorizationCodeServiceContractTest
    implements AuthorizationCodeServiceContract<
        MemoryAuthorizationCodeServiceContractTest.App,
        MemoryAuthorizationCodeServiceContractTest.Person> {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  @Override
  public AuthorizationCodeService<App, Person> newService() {
    return MemoryAuthorizationCodeService.create();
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
  public String supportedResource() {
    return "https://api.example.com/";
  }

  @Override
  public boolean supportsDpopJkt() {
    return true;
  }

  @Override
  public boolean supportsActor() {
    return true;
  }

  @Test
  void readsItsClockAndLifetimeAndKeepsEveryField() throws Exception {
    Clock fixed = Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC);
    MemoryAuthorizationCodeService<App, Person> service =
        MemoryAuthorizationCodeService.create(fixed, Duration.ofMinutes(2));
    assertEquals(
        Instant.parse("2026-01-01T00:02:00Z"), service.expiresAt(client(), user(), Scope.of("a")));
    assertThrows(
        IllegalArgumentException.class,
        () -> MemoryAuthorizationCodeService.create(fixed, Duration.ZERO));
    AuthorizationCode<App, Person> code =
        AuthorizationCode.builder(Secret.of("c1"), fixed.instant(), client(), user())
            .scope(Scope.of("a"))
            .build();
    AuthorizationCode<App, Person> copy = code.toBuilder().nonce("n").build();
    assertEquals(code.scope(), copy.scope());
    assertTrue(copy.toString().contains("[REDACTED]"));
  }
}
