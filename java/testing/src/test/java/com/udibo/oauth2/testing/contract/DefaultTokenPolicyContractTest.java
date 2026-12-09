package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.ScopeDecision;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.ManualClock;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;

class DefaultTokenPolicyContractTest
    implements TokenPolicyContract<
        DefaultTokenPolicyContractTest.App, DefaultTokenPolicyContractTest.Person> {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));

  @Override
  public TokenPolicy<App, Person> newPolicy() {
    return DefaultTokenPolicy.<App, Person>builder()
        .clock(clock)
        .refreshTokenMaxLifetime(Duration.ofDays(30))
        .build();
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
  public Clock clock() {
    return clock;
  }

  @Test
  void datesFromItsClockWithTheDefaultLifetimes() {
    Instant now = clock.instant();
    DefaultTokenPolicy<App, Person> policy =
        DefaultTokenPolicy.<App, Person>builder().clock(clock).build();
    assertEquals(now.plus(Duration.ofHours(1)), policy.accessTokenExpiresAt(client(), null, null));
    assertEquals(
        now.plus(Duration.ofDays(14)), policy.refreshTokenExpiresAt(client(), user(), null));
    assertNull(policy.refreshTokenFamilyExpiresAt(client(), user(), now, null));
    assertInstanceOf(ScopeDecision.Accept.class, policy.acceptedScope(client(), user(), null));
    assertEquals(
        now.plus(Duration.ofDays(30)),
        newPolicyUnchecked().refreshTokenFamilyExpiresAt(client(), null, now, null));
    DefaultTokenPolicy<App, Person> custom =
        DefaultTokenPolicy.<App, Person>builder()
            .clock(clock)
            .accessTokenLifetime(Duration.ofMinutes(5))
            .refreshTokenLifetime(Duration.ofDays(1))
            .refreshTokenMaxLifetime(null)
            .build();
    assertEquals(
        now.plus(Duration.ofMinutes(5)), custom.accessTokenExpiresAt(client(), null, null));
    assertEquals(
        now.plus(Duration.ofDays(1)), custom.refreshTokenExpiresAt(client(), user(), null));
    assertInstanceOf(DefaultTokenPolicy.class, DefaultTokenPolicy.create());
  }

  @Test
  void refusesLifetimesThatTruncateRefreshTokens() {
    assertThrows(
        IllegalArgumentException.class,
        () ->
            DefaultTokenPolicy.builder()
                .refreshTokenLifetime(Duration.ofDays(2))
                .refreshTokenMaxLifetime(Duration.ofDays(1))
                .build());
    assertThrows(
        IllegalArgumentException.class,
        () -> DefaultTokenPolicy.builder().accessTokenLifetime(Duration.ZERO));
    assertThrows(
        IllegalArgumentException.class,
        () -> DefaultTokenPolicy.builder().refreshTokenLifetime(Duration.ofSeconds(-1)));
  }

  @Test
  void scopeDecisionsHoldTheirScope() {
    Scope scope = Scope.parse("a b");
    assertEquals(scope, ((ScopeDecision.Grant) ScopeDecision.grant(scope)).scope());
    assertInstanceOf(ScopeDecision.Reject.class, ScopeDecision.reject());
  }

  private DefaultTokenPolicy<App, Person> newPolicyUnchecked() {
    return (DefaultTokenPolicy<App, Person>) newPolicy();
  }
}
