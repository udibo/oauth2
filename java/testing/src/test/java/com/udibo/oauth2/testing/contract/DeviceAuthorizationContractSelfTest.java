package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertThrows;

import com.udibo.oauth2.DeviceAuthorization;
import com.udibo.oauth2.DeviceAuthorizationKey;
import com.udibo.oauth2.DeviceAuthorizationService;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.testing.contract.MemoryDeviceAuthorizationServiceContractTest.App;
import com.udibo.oauth2.testing.contract.MemoryDeviceAuthorizationServiceContractTest.Person;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

/** The suite fails device stores that decide twice, so a passing run means something. */
class DeviceAuthorizationContractSelfTest {
  /** Approves and denies whatever it finds, decided or expired. */
  private static final class Overwriting implements DeviceAuthorizationService<App, Person> {
    @Override
    public Duration lifetime() {
      return Duration.ofMinutes(30);
    }

    private final Map<String, DeviceAuthorization<App, Person>> records = new ConcurrentHashMap<>();
    private final boolean dropsTheUser;

    Overwriting(boolean dropsTheUser) {
      this.dropsTheUser = dropsTheUser;
    }

    @Override
    public DeviceAuthorization<App, Person> save(DeviceAuthorization<App, Person> authorization) {
      records.put(authorization.deviceCode().expose(), authorization);
      records.put(authorization.userCode().expose(), authorization);
      return authorization;
    }

    @Override
    public @Nullable DeviceAuthorization<App, Person> getByDeviceCode(String deviceCode) {
      return records.get(deviceCode);
    }

    @Override
    public @Nullable DeviceAuthorization<App, Person> getByUserCode(String userCode) {
      return records.get(userCode);
    }

    private DeviceAuthorization<App, Person> find(DeviceAuthorizationKey key) {
      String code =
          switch (key) {
            case DeviceAuthorizationKey.DeviceCode d -> d.deviceCode().expose();
            case DeviceAuthorizationKey.UserCode u -> u.userCode().expose();
          };
      DeviceAuthorization<App, Person> found = records.get(code);
      if (found == null) {
        throw new IllegalStateException("not found");
      }
      return found;
    }

    @Override
    public DeviceAuthorization<App, Person> approve(
        DeviceAuthorizationKey key, Person user, @Nullable Scope scope) {
      return save(find(key).toBuilder().authorized(true).user(dropsTheUser ? null : user).build());
    }

    @Override
    public DeviceAuthorization<App, Person> deny(DeviceAuthorizationKey key) {
      return save(find(key).toBuilder().denied(true).build());
    }

    @Override
    public DeviceAuthorization<App, Person> updateLastPolled(
        DeviceAuthorizationKey key, Duration interval) {
      return save(find(key));
    }

    @Override
    public boolean revoke(DeviceAuthorizationKey key) {
      DeviceAuthorization<App, Person> found = find(key);
      records.remove(found.userCode().expose());
      return records.remove(found.deviceCode().expose()) != null;
    }
  }

  private static final class Suite extends MemoryDeviceAuthorizationServiceContractTest {
    private final boolean dropsTheUser;

    Suite(boolean dropsTheUser) {
      this.dropsTheUser = dropsTheUser;
    }

    @Override
    public DeviceAuthorizationService<App, Person> newService() {
      return new Overwriting(dropsTheUser);
    }
  }

  @Test
  void failsAStoreThatDecidesTwice() {
    Suite suite = new Suite(false);
    assertThrows(AssertionError.class, suite::approveKeepsTheFirstApproval);
    assertThrows(AssertionError.class, suite::approveRefusesADeniedAuthorization);
    assertThrows(AssertionError.class, suite::denyRefusesAnApprovedAuthorization);
    assertThrows(AssertionError.class, suite::approveRefusesAnExpiredAuthorization);
    assertThrows(AssertionError.class, suite::denyRefusesAnExpiredAuthorization);
    assertThrows(AssertionError.class, suite::approveRace);
    assertThrows(AssertionError.class, suite::updateLastPolledRecordsAPollTime);
  }

  @Test
  void failsAStoreThatLosesTheApprovingUser() {
    assertThrows(AssertionError.class, new Suite(true)::approveMarksTheApprovingUser);
  }
}
