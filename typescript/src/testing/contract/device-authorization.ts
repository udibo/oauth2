/**
 * Contract test suite for {@link DeviceAuthorizationService}
 * implementations (RFC 8628).
 *
 * @module
 */

import "../_secret-equality.ts";
import { Secret, SECRET_PLACEHOLDER } from "../../models/secret.ts";
import { secretText } from "./_secret.ts";
import { type Clock, systemClock } from "../../utils/clock.ts";
import type { OAuth2Types } from "../../models/types.ts";
import { setTimeout as delay, setImmediate } from "node:timers/promises";
import { assert, beforeEach, describe, expect, it } from "vitest";
import type { Client } from "../../models/client.ts";
import type { DeviceAuthorization } from "../../models/device-authorization.ts";
import type { ClientService } from "../../server/services/client.ts";
import {
  type DeviceAuthorizationService,
  deviceAuthorizationKey,
} from "../../server/services/device-authorization.ts";
import type { UserService } from "../../server/services/user.ts";
import type { MemoryUserShape } from "../services.ts";
import { CONCURRENT_CALLERS, race } from "./_race.ts";

/** Options for {@link runDeviceAuthorizationServiceContractTests}. */
export interface DeviceAuthorizationServiceContractOptions<
  App extends OAuth2Types<MemoryUserShape>,
> {
  /** Returns fresh services for each test. */
  makeServices():
    | Promise<{
        userService: UserService<App["user"]>;
        clientService: ClientService<App>;
        deviceAuthorizationService: DeviceAuthorizationService<App>;
      }>
    | {
        userService: UserService<App["user"]>;
        clientService: ClientService<App>;
        deviceAuthorizationService: DeviceAuthorizationService<App>;
      };
  /** Persists a user with the given password into the user service under test. */
  addUser(
    service: UserService<App["user"]>,
    user: App["user"],
    password: string,
  ): Promise<void>;
  /** Persists a client (optionally with a secret and owning user) into the client service under test. */
  addClient(
    service: ClientService<App>,
    client: App["client"],
    secret?: string,
    ownerUserId?: string,
  ): Promise<void>;
  /** Builds a distinct user fixture for the given sequence number. Defaults to a minimal `{ id, username }` shape. */
  makeUser?(seq: number): App["user"];
  /** Builds a distinct client fixture for the given sequence number. Defaults to a client granting the device-code grant. */
  makeClient?(seq: number): App["client"];
  /** Overrides the name passed to the outer `describe` block. */
  describeName?: string;
  /**
   * The clock the suite builds its fixture times from. Pass the store's own
   * clock, such as a `ManualClock`, so fixtures agree with it. Defaults to
   * {@linkcode systemClock}.
   */
  clock?: Clock;
}

const defaultMakeUser = <U extends MemoryUserShape>(seq: number): U =>
  ({ id: `u${seq}`, username: `user${seq}` }) as U;
const defaultMakeClient = <C extends Client>(seq: number): C =>
  ({
    id: `client-${seq}`,
    grants: ["urn:ietf:params:oauth:grant-type:device_code"],
  }) as C;

/** Runs the {@link DeviceAuthorizationService} contract suite. */
export function runDeviceAuthorizationServiceContractTests<
  App extends OAuth2Types<MemoryUserShape>,
>(options: DeviceAuthorizationServiceContractOptions<App>): void {
  const clock = options.clock ?? systemClock;
  const makeUser = options.makeUser ?? defaultMakeUser<App["user"]>;
  const makeClient = options.makeClient ?? defaultMakeClient<App["client"]>;

  describe(
    options.describeName ?? "DeviceAuthorizationService contract",
    () => {
      let userService: UserService<App["user"]>;
      let clientService: ClientService<App>;
      let deviceService: DeviceAuthorizationService<App>;
      let user: App["user"];
      let client: App["client"];

      beforeEach(async () => {
        const services = await options.makeServices();
        userService = services.userService;
        clientService = services.clientService;
        deviceService = services.deviceAuthorizationService;
        user = makeUser(1);
        client = makeClient(1);
        await options.addUser(userService, user, "pw");
        await options.addClient(clientService, client);
      });

      async function makeDeviceAuth(): Promise<DeviceAuthorization<App>> {
        return {
          deviceCode: Secret.from(
            await deviceService.generateDeviceCode(client),
          ),
          userCode: Secret.from(await deviceService.generateUserCode(client)),
          expiresAt: await deviceService.expiresAt(client),
          client,
          intervalSeconds: deviceService.intervalSeconds,
        };
      }

      it("generateDeviceCode and generateUserCode produce unique strings [contract:device-authorization-service/generatedevicecode-generateusercode-produce-unique-strings]", async () => {
        const d1 = await deviceService.generateDeviceCode(client);
        const d2 = await deviceService.generateDeviceCode(client);
        const u1 = await deviceService.generateUserCode(client);
        const u2 = await deviceService.generateUserCode(client);
        assert(!Secret.from(d1).equals(d2), "device codes should not collide");
        assert(!Secret.from(u1).equals(u2), "user codes should not collide");
      });

      it("save + lookup by device code [contract:device-authorization-service/save-lookup-device-code]", async () => {
        const auth = await makeDeviceAuth();
        await deviceService.save(auth);
        const fetched = await deviceService.getByDeviceCode(
          auth.deviceCode.expose(),
        );
        expect(
          secretText(fetched?.deviceCode, "DeviceAuthorization.deviceCode"),
        ).toBe(auth.deviceCode.expose());
        expect(fetched?.client.id).toStrictEqual(client.id);
      });

      it("save + lookup by user code [contract:device-authorization-service/save-lookup-user-code]", async () => {
        const auth = await makeDeviceAuth();
        await deviceService.save(auth);
        const fetched = await deviceService.getByUserCode(
          auth.userCode.expose(),
        );
        expect(
          secretText(fetched?.userCode, "DeviceAuthorization.userCode"),
        ).toBe(auth.userCode.expose());
      });

      it("getByDeviceCode / getByUserCode return undefined for unknown codes [contract:device-authorization-service/getbydevicecode-getbyusercode-return-undefined-unknown]", async () => {
        expect(await deviceService.getByDeviceCode("missing")).toBe(undefined);
        expect(await deviceService.getByUserCode("missing")).toBe(undefined);
      });

      it("getByDeviceCode / getByUserCode find nothing for the placeholder a secret prints, with an authorization saved [contract:device-authorization-service/getbydevicecode-getbyusercode-find-nothing-by-placeholder]", async () => {
        await deviceService.save(await makeDeviceAuth());
        const why =
          "a store that saved String(code) instead of code.expose() keys every authorization by the placeholder";
        expect(
          await deviceService.getByDeviceCode(SECRET_PLACEHOLDER),
          why,
        ).toBe(undefined);
        expect(await deviceService.getByUserCode(SECRET_PLACEHOLDER), why).toBe(
          undefined,
        );
      });

      it("approve marks the authorization with the approving user [contract:device-authorization-service/approve-marks-authorization-approving-user]", async () => {
        const auth = await makeDeviceAuth();
        await deviceService.save(auth);
        const approved = await deviceService.approve(
          deviceAuthorizationKey(auth),
          user,
        );
        expect(approved.authorized).toBe(true);
        expect((approved.user as MemoryUserShape).id).toStrictEqual(user.id);
        const refetched = await deviceService.getByDeviceCode(
          auth.deviceCode.expose(),
        );
        expect(refetched?.authorized).toBe(true);
      });

      it("deny marks the authorization as denied [contract:device-authorization-service/deny-marks-authorization-denied]", async () => {
        const auth = await makeDeviceAuth();
        await deviceService.save(auth);
        const denied = await deviceService.deny(deviceAuthorizationKey(auth));
        expect(denied.denied).toBe(true);
        const refetched = await deviceService.getByDeviceCode(
          auth.deviceCode.expose(),
        );
        expect(refetched?.denied).toBe(true);
      });

      it("updateLastPolled records a poll time [contract:device-authorization-service/updatelastpolled-records-poll-time]", async () => {
        const auth = await makeDeviceAuth();
        await deviceService.save(auth);
        const updated = await deviceService.updateLastPolled(
          deviceAuthorizationKey(auth),
          auth.intervalSeconds,
        );
        assert(updated.lastPolled instanceof Date);
        const refetched = await deviceService.getByDeviceCode(
          auth.deviceCode.expose(),
        );
        assert(refetched?.lastPolled instanceof Date);
      });

      it("revoke answers true only for the call that removed a live authorization [contract:device-authorization-service/revoke-answers-true-only-call]", async () => {
        const auth = await makeDeviceAuth();
        await deviceService.save(auth);

        expect(await deviceService.revoke(deviceAuthorizationKey(auth))).toBe(
          true,
        );
        expect(await deviceService.revoke(deviceAuthorizationKey(auth))).toBe(
          false,
        );
      });

      interface SavedDeviceAuth {
        auth: DeviceAuthorization<App>;
        byDeviceCode: DeviceAuthorization<App>;
        byUserCode: DeviceAuthorization<App>;
      }

      const racedShapes: [
        shape: string,
        recordFor: (
          saved: SavedDeviceAuth,
          caller: number,
        ) => DeviceAuthorization<App>,
      ][] = [
        [
          "every caller holds the getByDeviceCode record",
          (saved) => saved.byDeviceCode,
        ],
        [
          "every caller holds the getByUserCode record",
          (saved) => saved.byUserCode,
        ],
        [
          "callers alternate the two records",
          (saved, caller) =>
            caller % 2 === 0 ? saved.byDeviceCode : saved.byUserCode,
        ],
      ];

      async function saveDeviceAuth(): Promise<SavedDeviceAuth> {
        const auth = await makeDeviceAuth();
        await deviceService.save(auth);
        const byDeviceCode = await deviceService.getByDeviceCode(
          auth.deviceCode.expose(),
        );
        const byUserCode = await deviceService.getByUserCode(
          auth.userCode.expose(),
        );
        assert(byDeviceCode, "getByDeviceCode should resolve what was saved");
        assert(byUserCode, "getByUserCode should resolve what was saved");
        return { auth, byDeviceCode, byUserCode };
      }

      async function assertUnreachableByEitherCode(
        auth: DeviceAuthorization<App>,
      ): Promise<void> {
        expect(
          await deviceService.getByDeviceCode(auth.deviceCode.expose()),
          "a revoked authorization must not resolve by its device code",
        ).toBe(undefined);
        expect(
          await deviceService.getByUserCode(auth.userCode.expose()),
          "a revoked authorization must not resolve by its user code",
        ).toBe(undefined);
      }

      it("revoke by device code clears both the device-code and user-code lookups [contract:device-authorization-service/revoke-device-code-clears-both]", async () => {
        const { auth, byDeviceCode } = await saveDeviceAuth();
        expect(
          await deviceService.revoke(deviceAuthorizationKey(byDeviceCode)),
        ).toBe(true);
        await assertUnreachableByEitherCode(auth);
      });

      it("revoke by user code clears both the device-code and user-code lookups [contract:device-authorization-service/revoke-user-code-clears-both]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        expect(
          await deviceService.revoke(deviceAuthorizationKey(byUserCode)),
        ).toBe(true);
        await assertUnreachableByEitherCode(auth);
      });

      it("revoke answers true once across the device-code and user-code keys of one authorization [contract:device-authorization-service/revoke-answers-true-once-across]", async () => {
        const { byDeviceCode, byUserCode } = await saveDeviceAuth();
        expect(
          await deviceService.revoke(deviceAuthorizationKey(byDeviceCode)),
        ).toBe(true);
        expect(
          await deviceService.revoke(deviceAuthorizationKey(byUserCode)),
        ).toBe(false);
      });

      it(`revoke answers true to exactly one of ${CONCURRENT_CALLERS} concurrent claims [contract:device-authorization-service/revoke-answers-true-exactly-n]`, async () => {
        for (const [shape, recordFor] of racedShapes) {
          const saved = await saveDeviceAuth();
          const claims = await race((caller) =>
            deviceService.revoke(
              deviceAuthorizationKey(recordFor(saved, caller)),
            ),
          );
          expect(
            claims.filter(Boolean).length,
            `${shape}: overlapping polls each read their own copy of the ` +
              "authorization; without exchangeDeviceCode, every caller told " +
              "it claimed the device code mints its own tokens",
          ).toStrictEqual(1);
          await assertUnreachableByEitherCode(saved.auth);
        }
      });

      it("revoke by user code consumes the device code of an approved authorization [contract:device-authorization-service/revoke-user-code-consumes-device-code]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        await deviceService.approve(deviceAuthorizationKey(byUserCode), user);
        await deviceService.revoke(deviceAuthorizationKey(byUserCode));
        expect(
          await deviceService.getByDeviceCode(auth.deviceCode.expose()),
          "a cancelled authorization must not stay redeemable by its device code",
        ).toBe(undefined);
      });

      it("approve by user code [contract:device-authorization-service/approve-by-user-code]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        const approved = await deviceService.approve(
          deviceAuthorizationKey(byUserCode),
          user,
        );
        expect(approved.authorized).toBe(true);
        const refetched = await deviceService.getByDeviceCode(
          auth.deviceCode.expose(),
        );
        expect(refetched?.authorized).toBe(true);
        expect(
          (refetched?.user as MemoryUserShape | undefined)?.id,
        ).toStrictEqual(user.id);
      });

      it("approve by device code [contract:device-authorization-service/approve-by-device-code]", async () => {
        const { auth, byDeviceCode } = await saveDeviceAuth();
        await deviceService.approve(deviceAuthorizationKey(byDeviceCode), user);
        const refetched = await deviceService.getByUserCode(
          auth.userCode.expose(),
        );
        expect(refetched?.authorized).toBe(true);
      });

      it("deny by user code [contract:device-authorization-service/deny-by-user-code]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        const denied = await deviceService.deny(
          deviceAuthorizationKey(byUserCode),
        );
        expect(denied.denied).toBe(true);
        const refetched = await deviceService.getByDeviceCode(
          auth.deviceCode.expose(),
        );
        expect(refetched?.denied).toBe(true);
      });

      async function expectRefused(
        decision: Promise<unknown>,
        why: string,
      ): Promise<void> {
        let refused = false;
        try {
          await decision;
        } catch {
          refused = true;
        }
        expect(refused, why).toBe(true);
      }

      it("approve refuses an authorization that was already claimed, without restoring it [contract:device-authorization-service/approve-refuses-authorization-was-already]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        expect(await deviceService.revoke(deviceAuthorizationKey(auth))).toBe(
          true,
        );
        await expectRefused(
          deviceService.approve(deviceAuthorizationKey(byUserCode), user),
          "approving a claimed or cancelled authorization must reject",
        );
        await assertUnreachableByEitherCode(auth);
      });

      it("deny refuses an authorization that was already claimed, without restoring it [contract:device-authorization-service/deny-refuses-authorization-was-already]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        expect(await deviceService.revoke(deviceAuthorizationKey(auth))).toBe(
          true,
        );
        await expectRefused(
          deviceService.deny(deviceAuthorizationKey(byUserCode)),
          "denying a claimed or cancelled authorization must reject",
        );
        await assertUnreachableByEitherCode(auth);
      });

      it("approve refuses an authorization the user already approved, keeping the first approval [contract:device-authorization-service/approve-refuses-authorization-user-already]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        const other = makeUser(2);
        await options.addUser(userService, other, "pw");
        await deviceService.approve(deviceAuthorizationKey(byUserCode), user);
        await expectRefused(
          deviceService.approve(deviceAuthorizationKey(byUserCode), other),
          "a second approval must not re-bind the device to another user",
        );
        const refetched = await deviceService.getByDeviceCode(
          auth.deviceCode.expose(),
        );
        expect(
          (refetched?.user as MemoryUserShape | undefined)?.id,
        ).toStrictEqual(user.id);
      });

      it("approve refuses a denied authorization, which stays denied [contract:device-authorization-service/approve-refuses-denied-authorization-which]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        await deviceService.deny(deviceAuthorizationKey(byUserCode));
        await expectRefused(
          deviceService.approve(deviceAuthorizationKey(byUserCode), user),
          "a decision is final: approve after deny must reject",
        );
        const refetched = await deviceService.getByDeviceCode(
          auth.deviceCode.expose(),
        );
        expect(refetched?.denied).toBe(true);
        expect(refetched?.authorized).not.toBe(true);
      });

      it("deny refuses an approved authorization, which stays approved [contract:device-authorization-service/deny-refuses-approved-authorization-which]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        await deviceService.approve(deviceAuthorizationKey(byUserCode), user);
        await expectRefused(
          deviceService.deny(deviceAuthorizationKey(byUserCode)),
          "a decision is final: deny after approve must reject; cancel with revoke",
        );
        const refetched = await deviceService.getByDeviceCode(
          auth.deviceCode.expose(),
        );
        expect(refetched?.authorized).toBe(true);
        expect(refetched?.denied).not.toBe(true);
      });

      it("approve refuses an expired authorization [contract:device-authorization-service/approve-refuses-expired-authorization]", async () => {
        const auth = {
          ...(await makeDeviceAuth()),
          expiresAt: new Date(clock.now() - 1000),
        };
        await deviceService.save(auth);
        const byUserCode = await deviceService.getByUserCode(
          auth.userCode.expose(),
        );
        assert(byUserCode, "getByUserCode should resolve what was saved");
        await expectRefused(
          deviceService.approve(deviceAuthorizationKey(byUserCode), user),
          "an expired authorization must not be approved",
        );
        expect(
          (await deviceService.getByDeviceCode(auth.deviceCode.expose()))
            ?.authorized,
        ).not.toBe(true);
      });

      it("deny refuses an expired authorization [contract:device-authorization-service/deny-refuses-expired-authorization]", async () => {
        const auth = {
          ...(await makeDeviceAuth()),
          expiresAt: new Date(clock.now() - 1000),
        };
        await deviceService.save(auth);
        const byUserCode = await deviceService.getByUserCode(
          auth.userCode.expose(),
        );
        assert(byUserCode, "getByUserCode should resolve what was saved");
        await expectRefused(
          deviceService.deny(deviceAuthorizationKey(byUserCode)),
          "an expired authorization must not be denied",
        );
        expect(
          (await deviceService.getByDeviceCode(auth.deviceCode.expose()))
            ?.denied,
        ).not.toBe(true);
      });

      it(`approve takes effect for exactly one of ${CONCURRENT_CALLERS} concurrent approvals [contract:device-authorization-service/approve-takes-effect-exactly-n]`, async () => {
        const other = makeUser(2);
        await options.addUser(userService, other, "pw");
        for (const [shape, recordFor] of racedShapes) {
          const saved = await saveDeviceAuth();
          const results = await race(async (caller) => {
            try {
              return await deviceService.approve(
                deviceAuthorizationKey(recordFor(saved, caller)),
                caller % 4 < 2 ? user : other,
              );
            } catch {
              return undefined;
            }
          });
          const approved = results.filter((result) => result !== undefined);
          expect(
            approved.length,
            `${shape}: approval must be one conditional write on a pending record`,
          ).toBe(1);
          const winner = approved[0]?.user as MemoryUserShape | undefined;
          const refetched = await deviceService.getByDeviceCode(
            saved.auth.deviceCode.expose(),
          );
          expect(
            (refetched?.user as MemoryUserShape | undefined)?.id,
            `${shape}: the stored approval must be the one approve reported`,
          ).toStrictEqual(winner?.id);
        }
      });

      it("approve racing a claim never restores the claimed authorization [contract:device-authorization-service/approve-racing-claim-never-restores]", async () => {
        const approvals = CONCURRENT_CALLERS / 2;
        const rounds: [round: string, lag?: () => Promise<unknown>][] = [
          ["claims sent at once"],
          [
            "claims sent on the next turn of the event loop",
            () => setImmediate(),
          ],
          ["claims sent 1 ms after the approvals", () => delay(1)],
          ["claims sent 3 ms after the approvals", () => delay(3)],
        ];
        for (const [round, lag] of rounds) {
          const saved = await saveDeviceAuth();
          const claims = await race(async (caller) => {
            if (caller < approvals) {
              await deviceService
                .approve(deviceAuthorizationKey(saved.byUserCode), user)
                .catch(() => undefined);
              return false;
            }
            if (lag) await lag();
            return deviceService.revoke(
              deviceAuthorizationKey(saved.byDeviceCode),
            );
          });
          expect(
            claims.filter(Boolean).length,
            `${round}: exactly one revoke claims the authorization`,
          ).toStrictEqual(1);
          expect(
            await deviceService.getByDeviceCode(saved.auth.deviceCode.expose()),
            `${round}: an approval that overlaps the claim must not bring the device code back`,
          ).toBe(undefined);
          expect(
            await deviceService.getByUserCode(saved.auth.userCode.expose()),
            `${round}: an approval that overlaps the claim must not bring the user code back`,
          ).toBe(undefined);
        }
      });

      it("updateLastPolled by device code stores the interval it is given [contract:device-authorization-service/updatelastpolled-by-device-code]", async () => {
        const { auth, byDeviceCode } = await saveDeviceAuth();
        const slower = byDeviceCode.intervalSeconds + 5;
        const updated = await deviceService.updateLastPolled(
          deviceAuthorizationKey(byDeviceCode),
          slower,
        );
        assert(updated.lastPolled instanceof Date);
        expect(updated.intervalSeconds).toBe(slower);
        const refetched = await deviceService.getByDeviceCode(
          auth.deviceCode.expose(),
        );
        assert(
          refetched?.lastPolled instanceof Date,
          "the poll time must be visible to the next read",
        );
        expect(
          refetched.intervalSeconds,
          "a slow_down raises the interval the next poll is held to",
        ).toBe(slower);
      });
    },
  );
}
