package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.DeviceAuthorization;
import com.udibo.oauth2.DeviceAuthorizationKey;
import com.udibo.oauth2.DeviceAuthorizationService;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.User;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code device-authorization-service} contract suite ({@code
 * conformance/contracts/device-authorization-service.yaml}). Implement it in a test class whose
 * {@link #newService()} returns a fresh, empty service and whose {@link #client()}, {@link #user()}
 * and {@link #otherUser()} build the records the authorizations name.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface DeviceAuthorizationServiceContract<TClient extends Client, TUser extends User> {
  /** Concurrent callers in the race cases. */
  int CONCURRENT_CALLERS = 16;

  /**
   * A fresh, empty service for one test.
   *
   * @return the service under test
   * @throws Exception when it cannot be built
   */
  DeviceAuthorizationService<TClient, TUser> newService() throws Exception;

  /**
   * The client that starts each authorization.
   *
   * @return the client
   */
  TClient client();

  /**
   * The user who approves.
   *
   * @return the user
   */
  TUser user();

  /**
   * A second user, with another id, for the cases where two users race to approve.
   *
   * @return the user
   */
  TUser otherUser();

  /**
   * The clock the suite builds fixture times from: pass the store's own clock, such as a {@code
   * ManualClock}, so fixtures agree with it. The system clock by default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  private DeviceAuthorization.Builder<TClient, TUser> pending(
      DeviceAuthorizationService<TClient, TUser> service) throws Exception {
    return DeviceAuthorization.builder(
        Secret.of(service.generateDeviceCode(client(), null)),
        Secret.of(service.generateUserCode(client(), null)),
        service.expiresAt(client(), null),
        client(),
        service.interval());
  }

  private DeviceAuthorization<TClient, TUser> expired(
      DeviceAuthorizationService<TClient, TUser> service) throws Exception {
    return pending(service).expiresAt(clock().instant().minusSeconds(1)).build();
  }

  /**
   * A saved authorization and the records each lookup returns for it.
   *
   * @param auth the saved authorization
   * @param byDeviceCode what getByDeviceCode returned
   * @param byUserCode what getByUserCode returned
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  record Saved<TClient extends Client, TUser extends User>(
      DeviceAuthorization<TClient, TUser> auth,
      DeviceAuthorization<TClient, TUser> byDeviceCode,
      DeviceAuthorization<TClient, TUser> byUserCode) {}

  private Saved<TClient, TUser> saved(DeviceAuthorizationService<TClient, TUser> service)
      throws Exception {
    DeviceAuthorization<TClient, TUser> auth = service.save(pending(service).build());
    DeviceAuthorization<TClient, TUser> byDeviceCode =
        service.getByDeviceCode(auth.deviceCode().expose());
    DeviceAuthorization<TClient, TUser> byUserCode =
        service.getByUserCode(auth.userCode().expose());
    assertNotNull(byDeviceCode, "getByDeviceCode should resolve what was saved");
    assertNotNull(byUserCode, "getByUserCode should resolve what was saved");
    return new Saved<>(auth, byDeviceCode, byUserCode);
  }

  private static void assertUnreachable(
      DeviceAuthorizationService<?, ?> service, DeviceAuthorization<?, ?> auth) throws Exception {
    assertNull(
        service.getByDeviceCode(auth.deviceCode().expose()),
        "a revoked authorization must not resolve by its device code");
    assertNull(
        service.getByUserCode(auth.userCode().expose()),
        "a revoked authorization must not resolve by its user code");
  }

  private static @Nullable String userId(DeviceAuthorization<?, ?> auth) {
    User user = auth.user();
    return user == null ? null : user.id();
  }

  /** A decision the store must refuse. */
  interface Refused {
    /**
     * Makes the decision.
     *
     * @throws Exception when the store refuses it
     */
    void run() throws Exception;
  }

  private static void assertRefused(Refused decision, String why) throws InterruptedException {
    try {
      decision.run();
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return;
    }
    fail(why);
  }

  /** Which record each racing caller names the authorization by. */
  enum Shape {
    /** Every caller holds the getByDeviceCode record. */
    BY_DEVICE_CODE("every caller holds the getByDeviceCode record"),
    /** Every caller holds the getByUserCode record. */
    BY_USER_CODE("every caller holds the getByUserCode record"),
    /** Callers alternate the two records. */
    ALTERNATING("callers alternate the two records");

    private final String label;

    Shape(String label) {
      this.label = label;
    }

    <TClient extends Client, TUser extends User> DeviceAuthorization<TClient, TUser> record(
        Saved<TClient, TUser> saved, int caller) {
      return switch (this) {
        case BY_DEVICE_CODE -> saved.byDeviceCode();
        case BY_USER_CODE -> saved.byUserCode();
        case ALTERNATING -> caller % 2 == 0 ? saved.byDeviceCode() : saved.byUserCode();
      };
    }

    @Override
    public String toString() {
      return label;
    }
  }

  /** When the claims start, relative to the approvals they race. */
  enum Lag {
    /** Claims sent at once. */
    NONE("claims sent at once", -1),
    /** Claims sent 0.1 ms after the approvals. */
    TENTH_MS("claims sent 0.1 ms after the approvals", 0),
    /** Claims sent 1 ms after the approvals. */
    ONE_MS("claims sent 1 ms after the approvals", 1),
    /** Claims sent 3 ms after the approvals. */
    THREE_MS("claims sent 3 ms after the approvals", 3);

    private final String label;
    private final int millis;

    Lag(String label, int millis) {
      this.label = label;
      this.millis = millis;
    }

    void pause() throws InterruptedException {
      if (millis == 0) {
        Thread.sleep(Duration.ofNanos(100_000));
      } else if (millis > 0) {
        Thread.sleep(millis);
      }
    }

    @Override
    public String toString() {
      return label;
    }
  }

  /**
   * GenerateDeviceCode and generateUserCode produce unique strings.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "generateDeviceCode and generateUserCode produce unique strings"
          + " [contract:device-authorization-service/generatedevicecode-generateusercode-produce-unique-strings]")
  default void generatedCodesAreUnique() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    assertNotEquals(
        service.generateDeviceCode(client(), null),
        service.generateDeviceCode(client(), null),
        "device codes should not collide");
    assertNotEquals(
        service.generateUserCode(client(), null),
        service.generateUserCode(client(), null),
        "user codes should not collide");
  }

  /**
   * Save + lookup by device code.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "save + lookup by device code"
          + " [contract:device-authorization-service/save-lookup-device-code]")
  default void saveAndLookUpByDeviceCode() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    DeviceAuthorization<TClient, TUser> auth = service.save(pending(service).build());
    DeviceAuthorization<TClient, TUser> fetched =
        service.getByDeviceCode(auth.deviceCode().expose());
    assertNotNull(fetched);
    assertEquals(auth.deviceCode().expose(), fetched.deviceCode().expose());
    assertEquals(client().id(), fetched.client().id());
  }

  /**
   * Save + lookup by user code.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "save + lookup by user code"
          + " [contract:device-authorization-service/save-lookup-user-code]")
  default void saveAndLookUpByUserCode() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    DeviceAuthorization<TClient, TUser> auth = service.save(pending(service).build());
    DeviceAuthorization<TClient, TUser> fetched = service.getByUserCode(auth.userCode().expose());
    assertNotNull(fetched);
    assertEquals(auth.userCode().expose(), fetched.userCode().expose());
  }

  /**
   * getByDeviceCode and getByUserCode find nothing for unknown codes.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getByDeviceCode / getByUserCode return undefined for unknown codes"
          + " [contract:device-authorization-service/getbydevicecode-getbyusercode-return-undefined-unknown]")
  default void unknownCodesFindNothing() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    assertNull(service.getByDeviceCode("missing"));
    assertNull(service.getByUserCode("missing"));
  }

  /**
   * getByDeviceCode and getByUserCode find nothing for the placeholder a secret prints.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getByDeviceCode / getByUserCode find nothing for the placeholder a secret prints, with an authorization saved"
          + " [contract:device-authorization-service/getbydevicecode-getbyusercode-find-nothing-by-placeholder]")
  default void placeholderFindsNothing() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    service.save(pending(service).build());
    String why =
        "a store that saved String.valueOf(code) instead of code.expose() keys every"
            + " authorization by the placeholder";
    assertNull(service.getByDeviceCode(Secret.PLACEHOLDER), why);
    assertNull(service.getByUserCode(Secret.PLACEHOLDER), why);
  }

  /**
   * Approve marks the authorization with the approving user.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "approve marks the authorization with the approving user"
          + " [contract:device-authorization-service/approve-marks-authorization-approving-user]")
  default void approveMarksTheApprovingUser() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    DeviceAuthorization<TClient, TUser> auth = service.save(pending(service).build());
    DeviceAuthorization<TClient, TUser> approved =
        service.approve(DeviceAuthorizationKey.of(auth), user(), null);
    assertTrue(approved.authorized());
    assertEquals(user().id(), userId(approved));
    DeviceAuthorization<TClient, TUser> refetched =
        service.getByDeviceCode(auth.deviceCode().expose());
    assertNotNull(refetched);
    assertTrue(refetched.authorized());
  }

  /**
   * Deny marks the authorization as denied.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "deny marks the authorization as denied"
          + " [contract:device-authorization-service/deny-marks-authorization-denied]")
  default void denyMarksDenied() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    DeviceAuthorization<TClient, TUser> auth = service.save(pending(service).build());
    assertTrue(service.deny(DeviceAuthorizationKey.of(auth)).denied());
    DeviceAuthorization<TClient, TUser> refetched =
        service.getByDeviceCode(auth.deviceCode().expose());
    assertNotNull(refetched);
    assertTrue(refetched.denied());
  }

  /**
   * UpdateLastPolled records a poll time.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "updateLastPolled records a poll time"
          + " [contract:device-authorization-service/updatelastpolled-records-poll-time]")
  default void updateLastPolledRecordsAPollTime() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    DeviceAuthorization<TClient, TUser> auth = service.save(pending(service).build());
    assertNotNull(
        service.updateLastPolled(DeviceAuthorizationKey.of(auth), auth.interval()).lastPolled());
    DeviceAuthorization<TClient, TUser> refetched =
        service.getByDeviceCode(auth.deviceCode().expose());
    assertNotNull(refetched);
    assertNotNull(refetched.lastPolled());
  }

  /**
   * Revoke answers true only for the call that removed a live authorization.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revoke answers true only for the call that removed a live authorization"
          + " [contract:device-authorization-service/revoke-answers-true-only-call]")
  default void revokeAnswersTrueOnce() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    DeviceAuthorization<TClient, TUser> auth = service.save(pending(service).build());
    assertTrue(service.revoke(DeviceAuthorizationKey.of(auth)));
    assertFalse(service.revoke(DeviceAuthorizationKey.of(auth)));
  }

  /**
   * Revoke by device code clears both the device-code and user-code lookups.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revoke by device code clears both the device-code and user-code lookups"
          + " [contract:device-authorization-service/revoke-device-code-clears-both]")
  default void revokeByDeviceCodeClearsBoth() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    Saved<TClient, TUser> saved = saved(service);
    assertTrue(service.revoke(DeviceAuthorizationKey.of(saved.byDeviceCode())));
    assertUnreachable(service, saved.auth());
  }

  /**
   * Revoke by user code clears both the device-code and user-code lookups.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revoke by user code clears both the device-code and user-code lookups"
          + " [contract:device-authorization-service/revoke-user-code-clears-both]")
  default void revokeByUserCodeClearsBoth() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    Saved<TClient, TUser> saved = saved(service);
    assertTrue(service.revoke(DeviceAuthorizationKey.of(saved.byUserCode())));
    assertUnreachable(service, saved.auth());
  }

  /**
   * Revoke answers true once across the device-code and user-code keys of one authorization.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revoke answers true once across the device-code and user-code keys of one authorization"
          + " [contract:device-authorization-service/revoke-answers-true-once-across]")
  default void revokeAnswersTrueOnceAcrossKeys() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    Saved<TClient, TUser> saved = saved(service);
    assertTrue(service.revoke(DeviceAuthorizationKey.of(saved.byDeviceCode())));
    assertFalse(service.revoke(DeviceAuthorizationKey.of(saved.byUserCode())));
  }

  /**
   * revoke answers true to exactly one of the concurrent claims, for each record shape.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revoke answers true to exactly one of "
          + CONCURRENT_CALLERS
          + " concurrent claims"
          + " [contract:device-authorization-service/revoke-answers-true-exactly-n]")
  default void revokeRace() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    for (Shape shape : Shape.values()) {
      Saved<TClient, TUser> saved = saved(service);
      List<Boolean> claims =
          AuthRequestFixtures.race(
              CONCURRENT_CALLERS,
              i -> service.revoke(DeviceAuthorizationKey.of(shape.record(saved, i))));
      assertEquals(
          1,
          claims.stream().filter(Boolean::booleanValue).count(),
          shape
              + ": overlapping polls each read their own copy of the authorization; every caller"
              + " told it claimed the device code mints its own tokens");
      assertUnreachable(service, saved.auth());
    }
  }

  /**
   * Revoke by user code consumes the device code of an approved authorization.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "revoke by user code consumes the device code of an approved authorization"
          + " [contract:device-authorization-service/revoke-user-code-consumes-device-code]")
  default void revokeByUserCodeConsumesTheDeviceCode() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    Saved<TClient, TUser> saved = saved(service);
    service.approve(DeviceAuthorizationKey.of(saved.byUserCode()), user(), null);
    service.revoke(DeviceAuthorizationKey.of(saved.byUserCode()));
    assertNull(
        service.getByDeviceCode(saved.auth().deviceCode().expose()),
        "a cancelled authorization must not stay redeemable by its device code");
  }

  /**
   * Approve by user code.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "approve by user code" + " [contract:device-authorization-service/approve-by-user-code]")
  default void approveByUserCode() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    Saved<TClient, TUser> saved = saved(service);
    assertTrue(
        service.approve(DeviceAuthorizationKey.of(saved.byUserCode()), user(), null).authorized());
    DeviceAuthorization<TClient, TUser> refetched =
        service.getByDeviceCode(saved.auth().deviceCode().expose());
    assertNotNull(refetched);
    assertTrue(refetched.authorized());
    assertEquals(user().id(), userId(refetched));
  }

  /**
   * Approve by device code.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "approve by device code" + " [contract:device-authorization-service/approve-by-device-code]")
  default void approveByDeviceCode() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    Saved<TClient, TUser> saved = saved(service);
    service.approve(DeviceAuthorizationKey.of(saved.byDeviceCode()), user(), null);
    DeviceAuthorization<TClient, TUser> refetched =
        service.getByUserCode(saved.auth().userCode().expose());
    assertNotNull(refetched);
    assertTrue(refetched.authorized());
  }

  /**
   * Deny by user code.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("deny by user code" + " [contract:device-authorization-service/deny-by-user-code]")
  default void denyByUserCode() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    Saved<TClient, TUser> saved = saved(service);
    assertTrue(service.deny(DeviceAuthorizationKey.of(saved.byUserCode())).denied());
    DeviceAuthorization<TClient, TUser> refetched =
        service.getByDeviceCode(saved.auth().deviceCode().expose());
    assertNotNull(refetched);
    assertTrue(refetched.denied());
  }

  /**
   * Approve refuses an authorization that was already claimed, without restoring it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "approve refuses an authorization that was already claimed, without restoring it"
          + " [contract:device-authorization-service/approve-refuses-authorization-was-already]")
  default void approveRefusesAClaimedAuthorization() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    Saved<TClient, TUser> saved = saved(service);
    assertTrue(service.revoke(DeviceAuthorizationKey.of(saved.auth())));
    assertRefused(
        () -> service.approve(DeviceAuthorizationKey.of(saved.byUserCode()), user(), null),
        "approving a claimed or cancelled authorization must throw");
    assertUnreachable(service, saved.auth());
  }

  /**
   * Deny refuses an authorization that was already claimed, without restoring it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "deny refuses an authorization that was already claimed, without restoring it"
          + " [contract:device-authorization-service/deny-refuses-authorization-was-already]")
  default void denyRefusesAClaimedAuthorization() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    Saved<TClient, TUser> saved = saved(service);
    assertTrue(service.revoke(DeviceAuthorizationKey.of(saved.auth())));
    assertRefused(
        () -> service.deny(DeviceAuthorizationKey.of(saved.byUserCode())),
        "denying a claimed or cancelled authorization must throw");
    assertUnreachable(service, saved.auth());
  }

  /**
   * Approve refuses an authorization the user already approved, keeping the first approval.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "approve refuses an authorization the user already approved, keeping the first approval"
          + " [contract:device-authorization-service/approve-refuses-authorization-user-already]")
  default void approveKeepsTheFirstApproval() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    Saved<TClient, TUser> saved = saved(service);
    service.approve(DeviceAuthorizationKey.of(saved.byUserCode()), user(), null);
    assertRefused(
        () -> service.approve(DeviceAuthorizationKey.of(saved.byUserCode()), otherUser(), null),
        "a second approval must not re-bind the device to another user");
    DeviceAuthorization<TClient, TUser> refetched =
        service.getByDeviceCode(saved.auth().deviceCode().expose());
    assertNotNull(refetched);
    assertEquals(user().id(), userId(refetched));
  }

  /**
   * Approve refuses a denied authorization, which stays denied.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "approve refuses a denied authorization, which stays denied"
          + " [contract:device-authorization-service/approve-refuses-denied-authorization-which]")
  default void approveRefusesADeniedAuthorization() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    Saved<TClient, TUser> saved = saved(service);
    service.deny(DeviceAuthorizationKey.of(saved.byUserCode()));
    assertRefused(
        () -> service.approve(DeviceAuthorizationKey.of(saved.byUserCode()), user(), null),
        "a decision is final: approve after deny must throw");
    DeviceAuthorization<TClient, TUser> refetched =
        service.getByDeviceCode(saved.auth().deviceCode().expose());
    assertNotNull(refetched);
    assertTrue(refetched.denied());
    assertFalse(refetched.authorized());
  }

  /**
   * Deny refuses an approved authorization, which stays approved.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "deny refuses an approved authorization, which stays approved"
          + " [contract:device-authorization-service/deny-refuses-approved-authorization-which]")
  default void denyRefusesAnApprovedAuthorization() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    Saved<TClient, TUser> saved = saved(service);
    service.approve(DeviceAuthorizationKey.of(saved.byUserCode()), user(), null);
    assertRefused(
        () -> service.deny(DeviceAuthorizationKey.of(saved.byUserCode())),
        "a decision is final: deny after approve must throw; cancel with revoke");
    DeviceAuthorization<TClient, TUser> refetched =
        service.getByDeviceCode(saved.auth().deviceCode().expose());
    assertNotNull(refetched);
    assertTrue(refetched.authorized());
    assertFalse(refetched.denied());
  }

  /**
   * Approve refuses an expired authorization.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "approve refuses an expired authorization"
          + " [contract:device-authorization-service/approve-refuses-expired-authorization]")
  default void approveRefusesAnExpiredAuthorization() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    DeviceAuthorization<TClient, TUser> auth = service.save(expired(service));
    DeviceAuthorization<TClient, TUser> byUserCode =
        service.getByUserCode(auth.userCode().expose());
    assertNotNull(byUserCode, "getByUserCode should resolve what was saved");
    assertRefused(
        () -> service.approve(DeviceAuthorizationKey.of(byUserCode), user(), null),
        "an expired authorization must not be approved");
    DeviceAuthorization<TClient, TUser> refetched =
        service.getByDeviceCode(auth.deviceCode().expose());
    assertFalse(refetched != null && refetched.authorized());
  }

  /**
   * Deny refuses an expired authorization.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "deny refuses an expired authorization"
          + " [contract:device-authorization-service/deny-refuses-expired-authorization]")
  default void denyRefusesAnExpiredAuthorization() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    DeviceAuthorization<TClient, TUser> auth = service.save(expired(service));
    DeviceAuthorization<TClient, TUser> byUserCode =
        service.getByUserCode(auth.userCode().expose());
    assertNotNull(byUserCode, "getByUserCode should resolve what was saved");
    assertRefused(
        () -> service.deny(DeviceAuthorizationKey.of(byUserCode)),
        "an expired authorization must not be denied");
    DeviceAuthorization<TClient, TUser> refetched =
        service.getByDeviceCode(auth.deviceCode().expose());
    assertFalse(refetched != null && refetched.denied());
  }

  /**
   * approve takes effect for exactly one of the concurrent approvals, for each record shape.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "approve takes effect for exactly one of "
          + CONCURRENT_CALLERS
          + " concurrent approvals"
          + " [contract:device-authorization-service/approve-takes-effect-exactly-n]")
  default void approveRace() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    for (Shape shape : Shape.values()) {
      Saved<TClient, TUser> saved = saved(service);
      List<@Nullable DeviceAuthorization<TClient, TUser>> results =
          AuthRequestFixtures.race(
              CONCURRENT_CALLERS,
              i -> {
                try {
                  return service.approve(
                      DeviceAuthorizationKey.of(shape.record(saved, i)),
                      i % 4 < 2 ? user() : otherUser(),
                      null);
                } catch (Exception e) {
                  if (e instanceof InterruptedException) {
                    throw e;
                  }
                  return null;
                }
              });
      List<DeviceAuthorization<TClient, TUser>> approved = AuthRequestFixtures.winners(results);
      assertEquals(
          1,
          approved.size(),
          shape + ": approval must be one conditional write on a pending record");
      DeviceAuthorization<TClient, TUser> refetched =
          service.getByDeviceCode(saved.auth().deviceCode().expose());
      assertNotNull(refetched);
      assertEquals(
          userId(approved.get(0)),
          userId(refetched),
          shape + ": the stored approval must be the one approve reported");
    }
  }

  /**
   * Approve racing a claim never restores the claimed authorization.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "approve racing a claim never restores the claimed authorization"
          + " [contract:device-authorization-service/approve-racing-claim-never-restores]")
  default void approveRacingAClaim() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    int approvals = CONCURRENT_CALLERS / 2;
    for (Lag lag : Lag.values()) {
      Saved<TClient, TUser> saved = saved(service);
      List<Boolean> claims =
          AuthRequestFixtures.race(
              CONCURRENT_CALLERS,
              i -> {
                if (i < approvals) {
                  try {
                    service.approve(DeviceAuthorizationKey.of(saved.byUserCode()), user(), null);
                  } catch (Exception e) {
                    if (e instanceof InterruptedException) {
                      throw e;
                    }
                  }
                  return false;
                }
                lag.pause();
                return service.revoke(DeviceAuthorizationKey.of(saved.byDeviceCode()));
              });
      assertEquals(
          1,
          claims.stream().filter(Boolean::booleanValue).count(),
          lag + ": exactly one revoke claims the authorization");
      assertNull(
          service.getByDeviceCode(saved.auth().deviceCode().expose()),
          lag + ": an approval that overlaps the claim must not bring the device code back");
      assertNull(
          service.getByUserCode(saved.auth().userCode().expose()),
          lag + ": an approval that overlaps the claim must not bring the user code back");
    }
  }

  /**
   * UpdateLastPolled by device code stores the interval it is given.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "updateLastPolled by device code stores the interval it is given"
          + " [contract:device-authorization-service/updatelastpolled-by-device-code]")
  default void updateLastPolledStoresTheInterval() throws Exception {
    DeviceAuthorizationService<TClient, TUser> service = newService();
    Saved<TClient, TUser> saved = saved(service);
    Duration slower = saved.byDeviceCode().interval().plusSeconds(5);
    DeviceAuthorization<TClient, TUser> updated =
        service.updateLastPolled(DeviceAuthorizationKey.of(saved.byDeviceCode()), slower);
    assertNotNull(updated.lastPolled());
    assertEquals(slower, updated.interval());
    DeviceAuthorization<TClient, TUser> refetched =
        service.getByDeviceCode(saved.auth().deviceCode().expose());
    assertNotNull(refetched);
    assertNotNull(refetched.lastPolled(), "the poll time must be visible to the next read");
    assertEquals(
        slower, refetched.interval(), "a slow_down raises the interval the next poll is held to");
  }
}
