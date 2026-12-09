package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.CodeExchangeOutcome;
import com.udibo.oauth2.DeviceAuthorization;
import com.udibo.oauth2.DeviceAuthorizationKey;
import com.udibo.oauth2.DeviceAuthorizationService;
import com.udibo.oauth2.DeviceCodeTokenStore;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.testing.ManualClock;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryDeviceAuthorizationService;
import com.udibo.oauth2.testing.MemoryTokenStore;
import com.udibo.oauth2.testing.contract.MemoryDeviceCodeExchangeContractTest.App;
import com.udibo.oauth2.testing.contract.MemoryDeviceCodeExchangeContractTest.Person;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/** Runs the held cases against a store that checks, waits at the barrier, then claims and saves. */
class LockedDeviceCodeExchangeContractTest
    implements DeviceCodeExchangeContract<
        App, Person, LockedDeviceCodeExchangeContractTest.LockedStore> {
  /** Holds one lock across the check, the barrier, the claim and the save. */
  static final class LockedStore implements DeviceCodeTokenStore<App, Person> {
    private final ReentrantLock lock = new ReentrantLock();
    private final DeviceAuthorizationService<App, Person> devices;
    private final MemoryTokenStore<App, Person> backing;
    private final DeviceCodeExchangeBarriers barriers;
    private final @Nullable CodeExchangeOutcome<App, Person> broken;

    LockedStore(
        DeviceAuthorizationService<App, Person> devices,
        MemoryTokenStore<App, Person> backing,
        DeviceCodeExchangeBarriers barriers,
        @Nullable CodeExchangeOutcome<App, Person> broken) {
      this.devices = devices;
      this.backing = backing;
      this.barriers = barriers;
      this.broken = broken;
    }

    @Override
    public CodeExchangeOutcome<App, Person> exchangeDeviceCode(
        String deviceCode,
        DeviceAuthorization<App, Person> authorization,
        IssuedToken<App, Person> token)
        throws Exception {
      CodeExchangeOutcome<App, Person> answer = broken;
      if (answer != null) {
        // A broken store, for the suite's self-test: answers the same whatever happened.
        return answer;
      }
      lock.lockInterruptibly();
      try {
        if (devices.getByDeviceCode(deviceCode) == null) {
          return new CodeExchangeOutcome.Claimed<>();
        }
        try {
          barriers.afterClaim();
          // A poisoned client fails here, before anything is committed.
          Objects.requireNonNull(token.token().client().id());
        } catch (IllegalStateException e) {
          // A failed insert answers Claimed, with nothing committed.
          return new CodeExchangeOutcome.Claimed<>();
        }
        devices.revoke(new DeviceAuthorizationKey.DeviceCode(Secret.of(deviceCode)));
        backing.save(token.token());
        return new CodeExchangeOutcome.Exchanged<>(token);
      } finally {
        lock.unlock();
      }
    }

    @Override
    public @Nullable Token<App, Person> getToken(String accessToken) {
      return backing.getToken(accessToken);
    }

    @Override
    public @Nullable RefreshToken<App, Person> getRefreshToken(String refreshToken) {
      return backing.getRefreshToken(refreshToken);
    }

    @Override
    public @Nullable RefreshToken<App, Person> getRevokedRefreshToken(String refreshToken) {
      return backing.getRevokedRefreshToken(refreshToken);
    }

    @Override
    public Token<App, Person> save(Token<App, Person> token) {
      return backing.save(token);
    }

    @Override
    public RefreshToken<App, Person> saveRefreshToken(RefreshToken<App, Person> token) {
      return backing.saveRefreshToken(token);
    }

    @Override
    public boolean revoke(String value, TokenTypeHint tokenType) {
      return backing.revoke(value, tokenType);
    }

    @Override
    public boolean revokeFamily(String familyId) {
      return backing.revokeFamily(familyId);
    }

    @Override
    public boolean revokeByUser(String userId) {
      return backing.revokeByUser(userId);
    }
  }

  /** What a broken store answers to every exchange, or {@code null} for a working one. */
  @Nullable CodeExchangeOutcome<App, Person> broken() {
    return null;
  }

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));

  @Override
  public DeviceCodeExchangeContractServices<App, Person, LockedStore> newServices(
      DeviceCodeExchangeBarriers barriers) {
    MemoryDeviceAuthorizationService<App, Person> devices =
        MemoryDeviceAuthorizationService.create(
            clock, Duration.ofMinutes(30), Duration.ofSeconds(5));
    MemoryTokenStore<App, Person> backing =
        MemoryTokenStore.create(MemoryAuthorizationCodeService.create(), clock);
    return new DeviceCodeExchangeContractServices<>(
        devices, new LockedStore(devices, backing, barriers, broken()));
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
  public Clock clock() {
    return clock;
  }

  @Override
  public Token<App, Person> unpersistable(Token<App, Person> token) {
    return token.toBuilder().client(new App("client-1", true)).build();
  }

  @Override
  public @Nullable DeviceCodeExchangeContractServices<App, Person, LockedStore> openHandle(
      DeviceCodeExchangeContractServices<App, Person, LockedStore> services) {
    // Every handle shares the one in-memory backing store and its lock.
    return services;
  }
}
