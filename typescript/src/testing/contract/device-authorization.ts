/**
 * Contract test suite for {@link DeviceAuthorizationServiceInterface}
 * implementations (RFC 8628).
 *
 * @module
 */

import { setTimeout as delay, setImmediate } from "node:timers/promises";
import { assert, beforeEach, describe, expect, it } from "vitest";
import type { ClientInterface } from "../../models/client.ts";
import type { DeviceAuthorization } from "../../models/device-authorization.ts";
import type { AbstractScope, BasicScope } from "../../models/scope.ts";
import type { ClientServiceInterface } from "../../server/services/client.ts";
import type { DeviceAuthorizationServiceInterface } from "../../server/services/device-authorization.ts";
import type { UserServiceInterface } from "../../server/services/user.ts";
import type { MemoryUserShape } from "../services.ts";
import { CONCURRENT_CALLERS, race } from "./_race.ts";

/** Options for {@link runDeviceAuthorizationServiceContractTests}. */
export interface DeviceAuthorizationServiceContractOptions<
  C extends ClientInterface,
  U extends MemoryUserShape,
  S extends AbstractScope = BasicScope,
> {
  /** Returns fresh services for each test. */
  makeServices():
    | Promise<{
        userService: UserServiceInterface<U>;
        clientService: ClientServiceInterface<C, U>;
        deviceAuthorizationService: DeviceAuthorizationServiceInterface<
          C,
          U,
          S
        >;
      }>
    | {
        userService: UserServiceInterface<U>;
        clientService: ClientServiceInterface<C, U>;
        deviceAuthorizationService: DeviceAuthorizationServiceInterface<
          C,
          U,
          S
        >;
      };
  /** Persists a user with the given password into the user service under test. */
  addUser(
    service: UserServiceInterface<U>,
    user: U,
    password: string,
  ): Promise<void>;
  /** Persists a client (optionally with a secret and owning user) into the client service under test. */
  addClient(
    service: ClientServiceInterface<C, U>,
    client: C,
    secret?: string,
    ownerUserId?: string,
  ): Promise<void>;
  /** Builds a distinct user fixture for the given sequence number. Defaults to a minimal `{ id, username }` shape. */
  makeUser?(seq: number): U;
  /** Builds a distinct client fixture for the given sequence number. Defaults to a client granting the device-code grant. */
  makeClient?(seq: number): C;
  /** Overrides the name passed to the outer `describe` block. */
  describeName?: string;
}

const defaultMakeUser = <U extends MemoryUserShape>(seq: number): U =>
  ({ id: `u${seq}`, username: `user${seq}` }) as U;
const defaultMakeClient = <C extends ClientInterface>(seq: number): C =>
  ({
    id: `client-${seq}`,
    grants: ["urn:ietf:params:oauth:grant-type:device_code"],
  }) as C;

/** Runs the {@link DeviceAuthorizationServiceInterface} contract suite. */
export function runDeviceAuthorizationServiceContractTests<
  C extends ClientInterface,
  U extends MemoryUserShape,
  S extends AbstractScope = BasicScope,
>(options: DeviceAuthorizationServiceContractOptions<C, U, S>): void {
  const makeUser = options.makeUser ?? defaultMakeUser<U>;
  const makeClient = options.makeClient ?? defaultMakeClient<C>;

  describe(
    options.describeName ?? "DeviceAuthorizationServiceInterface contract",
    () => {
      let userService: UserServiceInterface<U>;
      let clientService: ClientServiceInterface<C, U>;
      let deviceService: DeviceAuthorizationServiceInterface<C, U, S>;
      let user: U;
      let client: C;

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

      async function makeDeviceAuth(): Promise<DeviceAuthorization<C, U, S>> {
        return {
          deviceCode: await deviceService.generateDeviceCode(client),
          userCode: await deviceService.generateUserCode(client),
          expiresAt: await deviceService.expiresAt(client),
          client,
          interval: deviceService.interval,
        };
      }

      it("generateDeviceCode and generateUserCode produce unique strings [contract:device-authorization-service/generatedevicecode-generateusercode-produce-unique-strings]", async () => {
        const d1 = await deviceService.generateDeviceCode(client);
        const d2 = await deviceService.generateDeviceCode(client);
        const u1 = await deviceService.generateUserCode(client);
        const u2 = await deviceService.generateUserCode(client);
        assert(d1 !== d2, "device codes should not collide");
        assert(u1 !== u2, "user codes should not collide");
      });

      it("save + lookup by device code [contract:device-authorization-service/save-lookup-device-code]", async () => {
        const auth = await makeDeviceAuth();
        await deviceService.save(auth);
        const fetched = await deviceService.getByDeviceCode(auth.deviceCode);
        expect(fetched?.deviceCode).toStrictEqual(auth.deviceCode);
        expect(fetched?.client.id).toStrictEqual(client.id);
      });

      it("save + lookup by user code [contract:device-authorization-service/save-lookup-user-code]", async () => {
        const auth = await makeDeviceAuth();
        await deviceService.save(auth);
        const fetched = await deviceService.getByUserCode(auth.userCode);
        expect(fetched?.userCode).toStrictEqual(auth.userCode);
      });

      it("getByDeviceCode / getByUserCode return undefined for unknown codes [contract:device-authorization-service/getbydevicecode-getbyusercode-return-undefined-unknown]", async () => {
        expect(await deviceService.getByDeviceCode("missing")).toBe(undefined);
        expect(await deviceService.getByUserCode("missing")).toBe(undefined);
      });

      it("approve marks the authorization with the approving user [contract:device-authorization-service/approve-marks-authorization-approving-user]", async () => {
        const auth = await makeDeviceAuth();
        await deviceService.save(auth);
        const approved = await deviceService.approve(auth, user);
        expect(approved.authorized).toBe(true);
        expect((approved.user as MemoryUserShape).id).toStrictEqual(user.id);
        const refetched = await deviceService.getByDeviceCode(auth.deviceCode);
        expect(refetched?.authorized).toBe(true);
      });

      it("deny marks the authorization as denied [contract:device-authorization-service/deny-marks-authorization-denied]", async () => {
        const auth = await makeDeviceAuth();
        await deviceService.save(auth);
        const denied = await deviceService.deny(auth);
        expect(denied.denied).toBe(true);
        const refetched = await deviceService.getByDeviceCode(auth.deviceCode);
        expect(refetched?.denied).toBe(true);
      });

      it("updateLastPolled records a poll time [contract:device-authorization-service/updatelastpolled-records-poll-time]", async () => {
        const auth = await makeDeviceAuth();
        await deviceService.save(auth);
        const updated = await deviceService.updateLastPolled(auth);
        assert(updated.lastPolled instanceof Date);
        const refetched = await deviceService.getByDeviceCode(auth.deviceCode);
        assert(refetched?.lastPolled instanceof Date);
      });

      it("revoke deletes by object and by string [contract:device-authorization-service/revoke-deletes-object-string]", async () => {
        const auth1 = await makeDeviceAuth();
        await deviceService.save(auth1);
        expect(await deviceService.revoke(auth1)).toBe(true);
        expect(await deviceService.getByDeviceCode(auth1.deviceCode)).toBe(
          undefined,
        );

        const auth2 = await makeDeviceAuth();
        await deviceService.save(auth2);
        expect(await deviceService.revoke(auth2.deviceCode)).toBe(true);
        expect(await deviceService.getByDeviceCode(auth2.deviceCode)).toBe(
          undefined,
        );
      });

      it("revoke answers true only for the call that removed a live authorization [contract:device-authorization-service/revoke-answers-true-only-call]", async () => {
        const auth = await makeDeviceAuth();
        await deviceService.save(auth);

        expect(await deviceService.revoke(auth)).toBe(true);
        expect(await deviceService.revoke(auth)).toBe(false);
        expect(await deviceService.revoke(auth.deviceCode)).toBe(false);
      });

      interface SavedDeviceAuth {
        auth: DeviceAuthorization<C, U, S>;
        byDeviceCode: DeviceAuthorization<C, U, S>;
        byUserCode: DeviceAuthorization<C, U, S>;
      }

      const racedShapes: [
        shape: string,
        recordFor: (
          saved: SavedDeviceAuth,
          caller: number,
        ) => DeviceAuthorization<C, U, S>,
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
          auth.deviceCode,
        );
        const byUserCode = await deviceService.getByUserCode(auth.userCode);
        assert(byDeviceCode, "getByDeviceCode should resolve what was saved");
        assert(byUserCode, "getByUserCode should resolve what was saved");
        return { auth, byDeviceCode, byUserCode };
      }

      async function assertUnreachableByEitherCode(
        auth: DeviceAuthorization<C, U, S>,
      ): Promise<void> {
        expect(
          await deviceService.getByDeviceCode(auth.deviceCode),
          "a revoked authorization must not resolve by its device code",
        ).toBe(undefined);
        expect(
          await deviceService.getByUserCode(auth.userCode),
          "a revoked authorization must not resolve by its user code",
        ).toBe(undefined);
      }

      it("revoke by full record clears both the device-code and user-code lookups [contract:device-authorization-service/revoke-full-record-clears-both]", async () => {
        const { auth } = await saveDeviceAuth();
        expect(await deviceService.revoke(auth)).toBe(true);
        await assertUnreachableByEitherCode(auth);
      });

      it("revoke by raw device code clears both the device-code and user-code lookups [contract:device-authorization-service/revoke-raw-device-code-clears]", async () => {
        const { auth } = await saveDeviceAuth();
        expect(await deviceService.revoke(auth.deviceCode)).toBe(true);
        await assertUnreachableByEitherCode(auth);
      });

      it("revoke accepts the record getByDeviceCode returns and clears both lookups [contract:device-authorization-service/revoke-accepts-record-getbydevicecode-returns]", async () => {
        const { auth, byDeviceCode } = await saveDeviceAuth();
        expect(await deviceService.revoke(byDeviceCode)).toBe(true);
        await assertUnreachableByEitherCode(auth);
      });

      it("revoke accepts the record getByUserCode returns and clears both lookups [contract:device-authorization-service/revoke-accepts-record-getbyusercode-returns]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        expect(await deviceService.revoke(byUserCode)).toBe(true);
        await assertUnreachableByEitherCode(auth);
      });

      it("revoke answers true once across the hydrated shapes of one authorization [contract:device-authorization-service/revoke-answers-true-once-across]", async () => {
        const { byDeviceCode, byUserCode } = await saveDeviceAuth();
        expect(await deviceService.revoke(byDeviceCode)).toBe(true);
        expect(await deviceService.revoke(byUserCode)).toBe(false);
      });

      it(`revoke answers true to exactly one of ${CONCURRENT_CALLERS} concurrent claims [contract:device-authorization-service/revoke-answers-true-exactly-n]`, async () => {
        for (const [shape, recordFor] of racedShapes) {
          const saved = await saveDeviceAuth();
          const claims = await race((caller) =>
            deviceService.revoke({ ...recordFor(saved, caller) }),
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

      it("revoke of a user-code-hydrated record consumes the device code [contract:device-authorization-service/revoke-user-code-hydrated-record]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        await deviceService.approve(byUserCode, user);
        await deviceService.revoke(byUserCode);
        expect(
          await deviceService.getByDeviceCode(auth.deviceCode),
          "a cancelled authorization must not stay redeemable by its device code",
        ).toBe(undefined);
      });

      it("approve accepts the record getByUserCode returns [contract:device-authorization-service/approve-accepts-record-getbyusercode-returns]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        const approved = await deviceService.approve(byUserCode, user);
        expect(approved.authorized).toBe(true);
        const refetched = await deviceService.getByDeviceCode(auth.deviceCode);
        expect(refetched?.authorized).toBe(true);
        expect(
          (refetched?.user as MemoryUserShape | undefined)?.id,
        ).toStrictEqual(user.id);
      });

      it("approve accepts the record getByDeviceCode returns [contract:device-authorization-service/approve-accepts-record-getbydevicecode-returns]", async () => {
        const { auth, byDeviceCode } = await saveDeviceAuth();
        await deviceService.approve(byDeviceCode, user);
        const refetched = await deviceService.getByUserCode(auth.userCode);
        expect(refetched?.authorized).toBe(true);
      });

      it("deny accepts the record getByUserCode returns [contract:device-authorization-service/deny-accepts-record-getbyusercode-returns]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        const denied = await deviceService.deny(byUserCode);
        expect(denied.denied).toBe(true);
        const refetched = await deviceService.getByDeviceCode(auth.deviceCode);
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
        expect(await deviceService.revoke(auth)).toBe(true);
        await expectRefused(
          deviceService.approve(byUserCode, user),
          "approving a claimed or cancelled authorization must reject",
        );
        await assertUnreachableByEitherCode(auth);
      });

      it("deny refuses an authorization that was already claimed, without restoring it [contract:device-authorization-service/deny-refuses-authorization-was-already]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        expect(await deviceService.revoke(auth)).toBe(true);
        await expectRefused(
          deviceService.deny(byUserCode),
          "denying a claimed or cancelled authorization must reject",
        );
        await assertUnreachableByEitherCode(auth);
      });

      it("approve refuses an authorization the user already approved, keeping the first approval [contract:device-authorization-service/approve-refuses-authorization-user-already]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        const other = makeUser(2);
        await options.addUser(userService, other, "pw");
        await deviceService.approve(byUserCode, user);
        await expectRefused(
          deviceService.approve(byUserCode, other),
          "a second approval must not re-bind the device to another user",
        );
        const refetched = await deviceService.getByDeviceCode(auth.deviceCode);
        expect(
          (refetched?.user as MemoryUserShape | undefined)?.id,
        ).toStrictEqual(user.id);
      });

      it("approve refuses a denied authorization, which stays denied [contract:device-authorization-service/approve-refuses-denied-authorization-which]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        await deviceService.deny(byUserCode);
        await expectRefused(
          deviceService.approve(byUserCode, user),
          "a decision is final: approve after deny must reject",
        );
        const refetched = await deviceService.getByDeviceCode(auth.deviceCode);
        expect(refetched?.denied).toBe(true);
        expect(refetched?.authorized).not.toBe(true);
      });

      it("deny refuses an approved authorization, which stays approved [contract:device-authorization-service/deny-refuses-approved-authorization-which]", async () => {
        const { auth, byUserCode } = await saveDeviceAuth();
        await deviceService.approve(byUserCode, user);
        await expectRefused(
          deviceService.deny(byUserCode),
          "a decision is final: deny after approve must reject; cancel with revoke",
        );
        const refetched = await deviceService.getByDeviceCode(auth.deviceCode);
        expect(refetched?.authorized).toBe(true);
        expect(refetched?.denied).not.toBe(true);
      });

      it("approve refuses an expired authorization [contract:device-authorization-service/approve-refuses-expired-authorization]", async () => {
        const auth = {
          ...(await makeDeviceAuth()),
          expiresAt: new Date(Date.now() - 1000),
        };
        await deviceService.save(auth);
        const byUserCode = await deviceService.getByUserCode(auth.userCode);
        assert(byUserCode, "getByUserCode should resolve what was saved");
        await expectRefused(
          deviceService.approve(byUserCode, user),
          "an expired authorization must not be approved",
        );
        expect(
          (await deviceService.getByDeviceCode(auth.deviceCode))?.authorized,
        ).not.toBe(true);
      });

      it("deny refuses an expired authorization [contract:device-authorization-service/deny-refuses-expired-authorization]", async () => {
        const auth = {
          ...(await makeDeviceAuth()),
          expiresAt: new Date(Date.now() - 1000),
        };
        await deviceService.save(auth);
        const byUserCode = await deviceService.getByUserCode(auth.userCode);
        assert(byUserCode, "getByUserCode should resolve what was saved");
        await expectRefused(
          deviceService.deny(byUserCode),
          "an expired authorization must not be denied",
        );
        expect(
          (await deviceService.getByDeviceCode(auth.deviceCode))?.denied,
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
                { ...recordFor(saved, caller) },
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
            saved.auth.deviceCode,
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
                .approve({ ...saved.byUserCode }, user)
                .catch(() => undefined);
              return false;
            }
            if (lag) await lag();
            return deviceService.revoke({ ...saved.byDeviceCode });
          });
          expect(
            claims.filter(Boolean).length,
            `${round}: exactly one revoke claims the authorization`,
          ).toStrictEqual(1);
          expect(
            await deviceService.getByDeviceCode(saved.auth.deviceCode),
            `${round}: an approval that overlaps the claim must not bring the device code back`,
          ).toBe(undefined);
          expect(
            await deviceService.getByUserCode(saved.auth.userCode),
            `${round}: an approval that overlaps the claim must not bring the user code back`,
          ).toBe(undefined);
        }
      });

      it("updateLastPolled accepts the record getByDeviceCode returns [contract:device-authorization-service/updatelastpolled-accepts-record-getbydevicecode-returns]", async () => {
        const { auth, byDeviceCode } = await saveDeviceAuth();
        const updated = await deviceService.updateLastPolled(byDeviceCode);
        assert(updated.lastPolled instanceof Date);
        const refetched = await deviceService.getByDeviceCode(auth.deviceCode);
        assert(
          refetched?.lastPolled instanceof Date,
          "the poll time must be visible to the next read",
        );
      });
    },
  );
}
