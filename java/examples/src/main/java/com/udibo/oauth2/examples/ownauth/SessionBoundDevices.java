package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.DeviceAuthorization;
import com.udibo.oauth2.DeviceAuthorizationKey;
import com.udibo.oauth2.DeviceAuthorizationService;
import com.udibo.oauth2.Scope;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * A device store that indexes each user's approvals no device has exchanged yet, so a password
 * reset can end an approval given before it, and that shows a device its approval only while the
 * IDP session that gave it is live.
 */
public final class SessionBoundDevices implements DeviceAuthorizationService<DemoClient, DemoUser> {
  private record Issued(String userCode, Instant expiresAt, @Nullable String issuerSession) {}

  private final DeviceAuthorizationService<DemoClient, DemoUser> devices;
  private final IdpSessions sessions;
  private final ReentrantLock lock = new ReentrantLock();
  private final Map<String, Map<String, DeviceAuthorization<DemoClient, DemoUser>>> approvedByUser =
      new HashMap<>();
  private final Map<String, Issued> issuedByDeviceCode = new HashMap<>();
  private final Map<String, String> deviceCodeByUserCode = new HashMap<>();

  /**
   * Wraps {@code devices}, checking sessions in {@code sessions}.
   *
   * @param devices the plain device store
   * @param sessions the IDP sessions
   */
  public SessionBoundDevices(
      DeviceAuthorizationService<DemoClient, DemoUser> devices, IdpSessions sessions) {
    this.devices = devices;
    this.sessions = sessions;
  }

  /**
   * Revokes every approval {@code userId} gave that no device has exchanged.
   *
   * @param userId the user
   * @throws Exception when the store fails
   */
  public void revokeAllByUser(String userId) throws Exception {
    Map<String, DeviceAuthorization<DemoClient, DemoUser>> approved;
    lock.lock();
    try {
      approved = approvedByUser.remove(userId);
    } finally {
      lock.unlock();
    }
    if (approved != null) {
      for (DeviceAuthorization<DemoClient, DemoUser> authorization :
          List.copyOf(approved.values())) {
        devices.revoke(DeviceAuthorizationKey.of(authorization));
      }
    }
  }

  @Override
  public Duration lifetime() {
    return devices.lifetime();
  }

  @Override
  public Duration interval() {
    return devices.interval();
  }

  @Override
  public Clock clock() {
    return devices.clock();
  }

  @Override
  public DeviceAuthorization<DemoClient, DemoUser> save(
      DeviceAuthorization<DemoClient, DemoUser> authorization) throws Exception {
    DeviceAuthorization<DemoClient, DemoUser> saved = devices.save(authorization);
    Instant now = devices.clock().instant();
    lock.lock();
    try {
      issuedByDeviceCode
          .entrySet()
          .removeIf(entry -> {
            boolean expired = !entry.getValue().expiresAt().isAfter(now);
            if (expired) {
              deviceCodeByUserCode.remove(entry.getValue().userCode());
            }
            return expired;
          });
      String deviceCode = saved.deviceCode().expose();
      String userCode = saved.userCode().expose();
      if (!deviceCode.isEmpty() && !userCode.isEmpty()) {
        deviceCodeByUserCode.put(userCode, deviceCode);
        issuedByDeviceCode.put(deviceCode, new Issued(userCode, saved.expiresAt(), null));
      }
    } finally {
      lock.unlock();
    }
    return saved;
  }

  @Override
  public @Nullable DeviceAuthorization<DemoClient, DemoUser> getByDeviceCode(String deviceCode)
      throws Exception {
    DeviceAuthorization<DemoClient, DemoUser> found = devices.getByDeviceCode(deviceCode);
    if (found == null || !found.authorized()) {
      return found;
    }
    Issued issued;
    lock.lock();
    try {
      issued = issuedByDeviceCode.get(deviceCode);
    } finally {
      lock.unlock();
    }
    String issuerSession = issued == null ? null : issued.issuerSession();
    if (issuerSession == null) {
      // Approved without a session this app knows: report it as still pending.
      return found.toBuilder().authorized(false).user(null).build();
    }
    return sessions.isLive(issuerSession) ? found : null;
  }

  @Override
  public @Nullable DeviceAuthorization<DemoClient, DemoUser> getByUserCode(String userCode)
      throws Exception {
    return devices.getByUserCode(userCode);
  }

  @Override
  public DeviceAuthorization<DemoClient, DemoUser> approve(
      DeviceAuthorizationKey key, DemoUser user, @Nullable Scope scope) throws Exception {
    String approvingSession = IssuerSession.current().idpSession();
    DeviceAuthorization<DemoClient, DemoUser> approved = devices.approve(key, user, scope);
    Instant now = devices.clock().instant();
    lock.lock();
    try {
      String deviceCode =
          switch (key) {
            case DeviceAuthorizationKey.DeviceCode code -> code.deviceCode().expose();
            case DeviceAuthorizationKey.UserCode code ->
                deviceCodeByUserCode.get(code.userCode().expose());
          };
      if (deviceCode != null) {
        issuedByDeviceCode.computeIfPresent(
            deviceCode,
            (code, issued) -> new Issued(issued.userCode(), issued.expiresAt(), approvingSession));
      }
      Map<String, DeviceAuthorization<DemoClient, DemoUser>> pending =
          approvedByUser.computeIfAbsent(user.id(), id -> new HashMap<>());
      pending.values().removeIf(entry -> !entry.expiresAt().isAfter(now));
      String index =
          approved.userCode().isEmpty()
              ? approved.deviceCode().expose()
              : approved.userCode().expose();
      pending.put(index, approved);
    } finally {
      lock.unlock();
    }
    return approved;
  }

  @Override
  public DeviceAuthorization<DemoClient, DemoUser> deny(DeviceAuthorizationKey key)
      throws Exception {
    return devices.deny(key);
  }

  @Override
  public DeviceAuthorization<DemoClient, DemoUser> updateLastPolled(
      DeviceAuthorizationKey key, Duration interval) throws Exception {
    return devices.updateLastPolled(key, interval);
  }

  @Override
  public boolean revoke(DeviceAuthorizationKey key) throws Exception {
    return devices.revoke(key);
  }
}
