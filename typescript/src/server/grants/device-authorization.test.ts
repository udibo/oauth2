import { Secret } from "../../models/secret.ts";
import { assert, describe, expect, it, vi } from "vitest";
import { rejection } from "../../_test_assert.ts";
import { FakeTime } from "../../_test_fake-time.ts";
import type { DeviceAuthorization } from "../../models/device-authorization.ts";
import { Scope } from "../../models/scope.ts";
import {
  AccessDeniedError,
  AuthorizationPendingError,
  ExpiredTokenError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  isOAuth2Error,
  ServerError,
  SlowDownError,
} from "../../errors.ts";
import {
  exchangeToken,
  MemoryClientService,
  MemoryDeviceAuthorizationService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  tokenRequest,
  withServices,
  servicesOf,
} from "../../testing/_test_fixtures.ts";
import { DeviceAuthorizationGrant } from "./device-authorization.ts";
import {
  type DeviceAuthorizationKey,
  deviceAuthorizationKey,
} from "../services/device-authorization.ts";
import { defaultTokenPolicy, opaqueTokenGenerator } from "../services/token.ts";

const tokenPolicy = defaultTokenPolicy<{
  client: TestClient;
  user: TestUser;
}>();
const tokenGenerator = opaqueTokenGenerator<{
  client: TestClient;
  user: TestUser;
}>();

/**
 * A compare-and-delete device authorization store that holds every write until
 * two polls have both read the authorization, so the read-then-delete window a
 * real store faces under concurrency is exercised deterministically instead of
 * by luck of scheduling.
 */
class RacingDeviceAuthorizationService extends MemoryDeviceAuthorizationService<{
  client: TestClient;
  user: TestUser;
}> {
  #bothRead = Promise.withResolvers<void>();
  #reads = 0;
  #claimedDeviceCodes = new Set<string>();

  override async getByDeviceCode(
    deviceCode: string,
  ): Promise<
    DeviceAuthorization<{ client: TestClient; user: TestUser }> | undefined
  > {
    const authorization = await super.getByDeviceCode(deviceCode);
    if (++this.#reads >= 2) this.#bothRead.resolve();
    return authorization;
  }

  override async updateLastPolled(
    key: DeviceAuthorizationKey,
    interval: number,
  ): Promise<DeviceAuthorization<{ client: TestClient; user: TestUser }>> {
    await this.#bothRead.promise;
    return await super.updateLastPolled(key, interval);
  }

  override async revoke(key: DeviceAuthorizationKey): Promise<boolean> {
    await this.#bothRead.promise;
    const code = key.kind === "deviceCode" ? key.deviceCode : key.userCode;
    if (this.#claimedDeviceCodes.has(code)) return false;
    this.#claimedDeviceCodes.add(code);
    return await super.revoke(key);
  }
}

/**
 * A store whose poll-time write always fails, standing in for the store a
 * losing poll meets after a concurrent poll consumed the device code. When
 * `consumedByConcurrentPoll` is set it deletes the record before failing, which
 * is what a real store does when its `UPDATE ... WHERE device_code = $1`
 * matches no row; otherwise the record survives and the failure is the store
 * itself breaking.
 */
class FailingPollWriteService extends MemoryDeviceAuthorizationService<{
  client: TestClient;
  user: TestUser;
}> {
  consumedByConcurrentPoll = false;
  readonly failure = new Error("poll-time write failed");

  override async updateLastPolled(
    key: DeviceAuthorizationKey,
  ): Promise<DeviceAuthorization<{ client: TestClient; user: TestUser }>> {
    if (this.consumedByConcurrentPoll) await super.revoke(key);
    throw this.failure;
  }
}

/**
 * A store that goes down mid-poll: the authorization is read, then the
 * poll-time write fails and so does the read the grant uses to classify it.
 * The grant must surface the **write** failure — the real cause an operator
 * needs — not whatever the recheck raised on its way to answering.
 */
class UnreachableStoreService extends MemoryDeviceAuthorizationService<{
  client: TestClient;
  user: TestUser;
}> {
  readonly writeFailure = new Error("poll-time write failed");
  readonly readFailure = new Error("recheck read failed");
  #reads = 0;

  override updateLastPolled(): Promise<
    DeviceAuthorization<{ client: TestClient; user: TestUser }>
  > {
    return Promise.reject(this.writeFailure);
  }

  override getByDeviceCode(
    deviceCode: string,
  ): Promise<
    DeviceAuthorization<{ client: TestClient; user: TestUser }> | undefined
  > {
    this.#reads++;
    return this.#reads === 1
      ? super.getByDeviceCode(deviceCode)
      : Promise.reject(this.readFailure);
  }
}

/** A store that counts the poll-time writes the grant performs. */
class PollWriteCountingService extends MemoryDeviceAuthorizationService<{
  client: TestClient;
  user: TestUser;
}> {
  pollWrites = 0;

  override updateLastPolled(
    key: DeviceAuthorizationKey,
    interval: number,
  ): Promise<DeviceAuthorization<{ client: TestClient; user: TestUser }>> {
    this.pollWrites++;
    return super.updateLastPolled(key, interval);
  }
}

const testUser: TestUser = { id: "user-1", username: "testuser" };
const testClient: TestClient = { id: "client-1", confidential: true };

async function createTestGrant() {
  const userService = new MemoryUserService();
  const clientService = new MemoryClientService({ userService });
  const deviceAuthorizationService = new MemoryDeviceAuthorizationService({
    clientService,
    userService,
  });
  const tokenService = new MemoryTokenStore({
    clientService,
    userService,
    deviceAuthorizationService,
  });

  await userService.add(testUser, "password");

  const grant = withServices(
    new DeviceAuthorizationGrant<{ client: TestClient; user: TestUser }>(),
    {
      clientService,
      tokenService,
      deviceAuthorizationService,
      tokenPolicy,
      tokenGenerator,
    },
  );

  return { grant, clientService, tokenService, deviceAuthorizationService };
}

async function createGrantWithStore<
  Store extends MemoryDeviceAuthorizationService<{
    client: TestClient;
    user: TestUser;
  }>,
>(
  createStore: (options: {
    clientService: MemoryClientService<{ client: TestClient; user: TestUser }>;
    userService: MemoryUserService<TestUser>;
  }) => Store,
): Promise<{
  grant: DeviceAuthorizationGrant<{ client: TestClient; user: TestUser }>;
  deviceAuthorizationService: Store;
}> {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<{
    client: TestClient;
    user: TestUser;
  }>({
    userService,
  });
  const deviceAuthorizationService = createStore({
    clientService,
    userService,
  });
  const tokenService = new MemoryTokenStore({
    clientService,
    userService,
    deviceAuthorizationService,
  });

  await userService.add(testUser, "password");
  await clientService.add(testClient, "secret", testUser.id);

  const grant = withServices(
    new DeviceAuthorizationGrant<{ client: TestClient; user: TestUser }>(),
    {
      clientService,
      tokenService,
      deviceAuthorizationService,
      tokenPolicy,
      tokenGenerator,
    },
  );

  return { grant, deviceAuthorizationService };
}

async function createExchangingGrant() {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<{
    client: TestClient;
    user: TestUser;
  }>({
    userService,
  });
  const deviceAuthorizationService = new MemoryDeviceAuthorizationService<{
    client: TestClient;
    user: TestUser;
  }>({ clientService, userService });
  const tokenService = new MemoryTokenStore<{
    client: TestClient;
    user: TestUser;
  }>({
    clientService,
    userService,
    deviceAuthorizationService,
  });
  await userService.add(testUser, "password");
  await clientService.add(testClient, "secret", testUser.id);
  const grant = withServices(
    new DeviceAuthorizationGrant<{ client: TestClient; user: TestUser }>(),
    {
      clientService,
      tokenService,
      deviceAuthorizationService,
      tokenPolicy,
      tokenGenerator,
    },
  );
  await deviceAuthorizationService.save({
    deviceCode: new Secret("exchanged-code"),
    userCode: new Secret("EXCH-1234"),
    expiresAt: new Date(Date.now() + 300000),
    client: testClient,
    interval: 0,
    authorized: true,
    user: testUser,
  });
  const poll = () =>
    exchangeToken(
      grant,
      tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "exchanged-code",
      }),
      testClient,
    );
  return { tokenService, deviceAuthorizationService, poll };
}

async function createApprovedGrant(options: {
  scope?: string;
  interval?: number;
}) {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<{
    client: TestClient;
    user: TestUser;
  }>({
    userService,
  });
  const deviceAuthorizationService = new MemoryDeviceAuthorizationService<{
    client: TestClient;
    user: TestUser;
  }>({ clientService, userService });
  const tokenService = new MemoryTokenStore<{
    client: TestClient;
    user: TestUser;
  }>({
    clientService,
    userService,
    deviceAuthorizationService,
  });
  await userService.add(testUser, "password");
  await clientService.add(testClient, "secret", testUser.id);
  const grant = withServices(
    new DeviceAuthorizationGrant<{ client: TestClient; user: TestUser }>(),
    {
      clientService,
      tokenService,
      deviceAuthorizationService,
      tokenPolicy,
      tokenGenerator,
    },
  );
  await deviceAuthorizationService.save({
    deviceCode: new Secret("scoped-code"),
    userCode: new Secret("SCOP-1234"),
    expiresAt: new Date(Date.now() + 300000),
    client: testClient,
    interval: options.interval ?? 0,
    authorized: true,
    user: testUser,
    ...(options.scope === ""
      ? {}
      : {
          scope: new Scope(options.scope ?? "read admin"),
        }),
  });
  const poll = () =>
    exchangeToken(
      grant,
      tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "scoped-code",
      }),
      testClient,
    );
  return { tokenService, deviceAuthorizationService, poll, grant };
}

describe("DeviceAuthorizationGrant", () => {
  describe("scope policy", () => {
    it("binds the token to the request's DPoP key", async () => {
      const { tokenService, grant } = await createApprovedGrant({});
      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "scoped-code",
      });

      const token = await grant.token(
        { request, body: await request.clone().formData() },
        servicesOf(grant),
        { client: testClient, method: "none" },
        { confirmation: { jkt: "proof-key" } },
      );

      expect(
        (await tokenService.getToken(token.accessToken.expose()))?.confirmation,
      ).toEqual({ jkt: "proof-key" });
    });

    it("asks acceptedScope about the stored scope for the approving user", async () => {
      const { poll } = await createApprovedGrant({});
      using accepted = vi.spyOn(tokenPolicy, "acceptedScope");

      await poll();

      expect(accepted).toHaveBeenCalledTimes(1);
      const [client, user, scope] = accepted.mock.calls[0]!;
      expect(client.id).toBe(testClient.id);
      expect(user?.id).toBe(testUser.id);
      expect(scope?.toString()).toBe("read admin");
    });

    it("refuses with invalid_scope, issues nothing and spends the approval when the policy refuses", async () => {
      const { tokenService, deviceAuthorizationService, poll } =
        await createApprovedGrant({});
      using accepted = vi.spyOn(tokenPolicy, "acceptedScope");
      accepted.mockResolvedValue({ kind: "reject" });
      using save = vi.spyOn(tokenService, "save");
      using generate = vi.spyOn(tokenGenerator, "generateAccessToken");

      await rejection(poll(), InvalidScopeError, "invalid scope");

      expect(generate).not.toHaveBeenCalled();
      expect(save).not.toHaveBeenCalled();
      expect(
        await deviceAuthorizationService.getByDeviceCode("scoped-code"),
      ).toBe(undefined);
    });

    it("issues the narrowed scope when the policy narrows it", async () => {
      const { tokenService, poll } = await createApprovedGrant({});
      using accepted = vi.spyOn(tokenPolicy, "acceptedScope");
      accepted.mockResolvedValue({
        kind: "grant",
        scope: new Scope("read"),
      });

      const token = await poll();

      expect(token.scope?.toString()).toBe("read");
      expect(
        (
          await tokenService.getToken(token.accessToken.expose())
        )?.scope?.toString(),
      ).toBe("read");
    });

    it("refuses with invalid_scope, issues nothing and spends the approval when the policy widens the approved scope", async () => {
      const { tokenService, deviceAuthorizationService, poll } =
        await createApprovedGrant({});
      using accepted = vi.spyOn(tokenPolicy, "acceptedScope");
      accepted.mockResolvedValue({
        kind: "grant",
        scope: new Scope("read admin delete"),
      });
      using save = vi.spyOn(tokenService, "save");
      using generate = vi.spyOn(tokenGenerator, "generateAccessToken");

      await rejection(
        poll(),
        InvalidScopeError,
        "accepted scope exceeds the approved scope",
      );

      expect(generate).not.toHaveBeenCalled();
      expect(save).not.toHaveBeenCalled();
      expect(
        await deviceAuthorizationService.getByDeviceCode("scoped-code"),
      ).toBe(undefined);
    });

    it("refuses with invalid_scope and spends the approval when the approval named no scope and the policy returns one", async () => {
      const { tokenService, deviceAuthorizationService, poll } =
        await createApprovedGrant({ scope: "" });
      using accepted = vi.spyOn(tokenPolicy, "acceptedScope");
      accepted.mockResolvedValue({
        kind: "grant",
        scope: new Scope("read"),
      });
      using save = vi.spyOn(tokenService, "save");

      await rejection(
        poll(),
        InvalidScopeError,
        "accepted scope exceeds the approved scope",
      );

      expect(save).not.toHaveBeenCalled();
      expect(
        await deviceAuthorizationService.getByDeviceCode("scoped-code"),
      ).toBe(undefined);
    });

    it("issues the approved scope unchanged when the policy returns an equal scope", async () => {
      const { poll } = await createApprovedGrant({});
      using accepted = vi.spyOn(tokenPolicy, "acceptedScope");
      accepted.mockResolvedValue({
        kind: "grant",
        scope: new Scope("admin read"),
      });

      expect((await poll()).scope?.toString()).toBe("admin read");
    });

    it("records the poll when the policy itself fails, so an immediate retry is told to slow down", async () => {
      const { poll } = await createApprovedGrant({ interval: 5 });
      using accepted = vi.spyOn(tokenPolicy, "acceptedScope");
      accepted.mockRejectedValueOnce(new Error("scope policy unavailable"));

      await rejection(poll(), Error, "scope policy unavailable");

      await rejection(poll(), SlowDownError, "polling too frequently");
      expect(accepted).toHaveBeenCalledTimes(1);
    });

    it("records the poll when the token store's exchange fails, so an immediate retry is told to slow down", async () => {
      const { tokenService, poll } = await createApprovedGrant({ interval: 5 });
      using exchange = vi.spyOn(tokenService, "exchangeDeviceCode");
      exchange.mockRejectedValueOnce(new Error("store connection lost"));

      await rejection(poll(), Error, "store connection lost");

      await rejection(poll(), SlowDownError, "polling too frequently");
      expect(exchange).toHaveBeenCalledTimes(1);
    });

    it("keeps the approval claimable when the policy itself fails", async () => {
      const { deviceAuthorizationService, poll } = await createApprovedGrant(
        {},
      );
      const failure = new Error("scope policy unavailable");
      using accepted = vi.spyOn(tokenPolicy, "acceptedScope");
      accepted.mockRejectedValueOnce(failure);

      expect(await rejection(poll())).toBe(failure);

      expect(
        (await deviceAuthorizationService.getByDeviceCode("scoped-code"))
          ?.authorized,
      ).toBe(true);
      expect((await poll()).scope?.toString()).toBe("read admin");
    });
  });

  describe("grantType", () => {
    it("should return the RFC 8628 grant type URI", async () => {
      const { grant } = await createTestGrant();
      expect(grant.grantType).toBe(
        "urn:ietf:params:oauth:grant-type:device_code",
      );
    });
  });

  describe("initiateDeviceAuthorization", () => {
    it("should create device authorization with device_code and user_code", async () => {
      const { grant, clientService } = await createTestGrant();
      await clientService.add(testClient, "secret");

      const authorization = await grant.initiateDeviceAuthorization(
        testClient,
        servicesOf(grant),
      );

      expect(typeof authorization.deviceCode.expose()).toBe("string");
      expect(typeof authorization.userCode.expose()).toBe("string");
      expect(authorization.client.id).toBe(testClient.id);
      expect(typeof authorization.expiresAt).toBe("object");
      expect(authorization.interval).toBe(5);
    });

    it("should include scope when provided", async () => {
      const { grant, clientService } = await createTestGrant();
      await clientService.add(testClient, "secret");
      const scope = new Scope("read write");

      const authorization = await grant.initiateDeviceAuthorization(
        testClient,
        servicesOf(grant),
        scope,
      );

      expect(authorization.scope?.toString()).toBe("read write");
    });

    it("should not include scope when none is provided", async () => {
      const { grant, clientService } = await createTestGrant();
      await clientService.add(testClient, "secret");

      const authorization = await grant.initiateDeviceAuthorization(
        testClient,
        servicesOf(grant),
      );

      expect(authorization.scope).toBe(undefined);
    });

    it("should save the authorization", async () => {
      const { grant, clientService, deviceAuthorizationService } =
        await createTestGrant();
      await clientService.add(testClient, "secret");

      const authorization = await grant.initiateDeviceAuthorization(
        testClient,
        servicesOf(grant),
      );

      const saved = await deviceAuthorizationService.getByDeviceCode(
        authorization.deviceCode.expose(),
      );
      expect(saved?.deviceCode).toStrictEqual(authorization.deviceCode);
    });
  });

  describe("token", () => {
    it("should throw InvalidRequestError when device_code is missing", async () => {
      const { grant, clientService } = await createTestGrant();
      await clientService.add(testClient, "secret");

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        InvalidRequestError,
        "device_code parameter required",
      );
    });

    it("should throw InvalidGrantError for non-existent device_code", async () => {
      const { grant, clientService } = await createTestGrant();
      await clientService.add(testClient, "secret");

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "non-existent",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        InvalidGrantError,
        "invalid device_code",
      );
    });

    it("should throw ExpiredTokenError for expired device_code", async () => {
      const { grant, clientService, deviceAuthorizationService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const authorization = {
        deviceCode: new Secret("expired-code"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() - 1000),
        client: testClient,
        interval: 5,
      };
      await deviceAuthorizationService.save(authorization);

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "expired-code",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        ExpiredTokenError,
        "device_code has expired",
      );
    });

    it("refuses a device_code at the instant it expires (spec/expiry.yaml)", async () => {
      using time = new FakeTime(Date.UTC(2030, 0, 1));
      const { grant, clientService, deviceAuthorizationService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);
      await deviceAuthorizationService.save({
        deviceCode: new Secret("boundary-code"),
        userCode: new Secret("ABCD-5678"),
        expiresAt: new Date(time.now),
        client: testClient,
        interval: 5,
      });

      await rejection(
        () =>
          exchangeToken(
            grant,
            tokenRequest({
              grant_type: "urn:ietf:params:oauth:grant-type:device_code",
              device_code: "boundary-code",
            }),
            testClient,
          ),
        ExpiredTokenError,
        "device_code has expired",
      );
    });

    it("should revoke expired device_code when detected", async () => {
      const { grant, clientService, deviceAuthorizationService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const authorization = {
        deviceCode: new Secret("expired-revoke"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() - 1000),
        client: testClient,
        interval: 5,
      };
      await deviceAuthorizationService.save(authorization);

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "expired-revoke",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        ExpiredTokenError,
      );

      const revoked =
        await deviceAuthorizationService.getByDeviceCode("expired-revoke");
      expect(revoked).toBe(undefined);
    });

    it("should throw InvalidGrantError when device_code belongs to different client", async () => {
      const { grant, clientService, deviceAuthorizationService } =
        await createTestGrant();
      const otherClient: TestClient = { id: "other-client" };
      await clientService.add(testClient, "secret", testUser.id);
      await clientService.add(otherClient);

      const authorization = {
        deviceCode: new Secret("test-code"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: otherClient,
        interval: 5,
      };
      await deviceAuthorizationService.save(authorization);

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "test-code",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        InvalidGrantError,
        "device_code was issued to another client",
      );
    });

    describe("polling a device_code issued to another client", () => {
      const LIVE = () => new Date(Date.now() + 300000);
      const EXPIRED = () => new Date(Date.now() - 1000);

      async function createForeignAuthorization(expiresAt: Date) {
        const { grant, clientService, deviceAuthorizationService } =
          await createTestGrant();
        const otherClient: TestClient = { id: "other-client" };
        await clientService.add(testClient, "secret", testUser.id);
        await clientService.add(otherClient);
        await deviceAuthorizationService.save({
          deviceCode: new Secret("foreign-code"),
          userCode: new Secret("WXYZ-9876"),
          expiresAt,
          client: otherClient,
          interval: 5,
        });
        return { grant, deviceAuthorizationService };
      }

      async function refusalFor(
        grant: DeviceAuthorizationGrant<{ client: TestClient; user: TestUser }>,
        deviceCode: string,
      ): Promise<{ code: string | undefined; message: string }> {
        const request = tokenRequest({
          grant_type: "urn:ietf:params:oauth:grant-type:device_code",
          device_code: deviceCode,
        });
        const error = await rejection(() =>
          exchangeToken(grant, request, testClient),
        );
        assert(
          isOAuth2Error(error),
          "the grant must refuse a poll with an OAuth2 error",
        );
        return { code: error.extensions.error, message: error.message };
      }

      it("answers invalid_grant for a device_code that was never issued", async () => {
        const { grant } = await createForeignAuthorization(LIVE());

        expect(await refusalFor(grant, "never-issued")).toStrictEqual({
          code: "invalid_grant",
          message: "invalid device_code",
        });
      });

      it("answers invalid_grant for a live device_code owned by another client", async () => {
        const { grant } = await createForeignAuthorization(LIVE());

        expect(await refusalFor(grant, "foreign-code")).toStrictEqual({
          code: "invalid_grant",
          message: "device_code was issued to another client",
        });
      });

      it("answers invalid_grant, not expired_token, for an expired device_code owned by another client", async () => {
        const { grant } = await createForeignAuthorization(EXPIRED());

        expect(await refusalFor(grant, "foreign-code")).toStrictEqual({
          code: "invalid_grant",
          message: "device_code was issued to another client",
        });
      });

      it("leaves an expired device_code owned by another client stored", async () => {
        const { grant, deviceAuthorizationService } =
          await createForeignAuthorization(EXPIRED());

        await refusalFor(grant, "foreign-code");

        const stillStored =
          await deviceAuthorizationService.getByDeviceCode("foreign-code");
        assert(
          stillStored,
          "an unauthenticated poll must not destroy another client's record",
        );
      });
    });

    it("should throw AuthorizationPendingError when user has not authorized", async () => {
      const { grant, clientService, deviceAuthorizationService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const authorization = {
        deviceCode: new Secret("pending-code"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        authorized: false,
      };
      await deviceAuthorizationService.save(authorization);

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "pending-code",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        AuthorizationPendingError,
        "authorization request is pending user approval",
      );
    });

    it("should update lastPolled timestamp on each poll", async () => {
      const { grant, clientService, deviceAuthorizationService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const authorization = {
        deviceCode: new Secret("poll-track"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        authorized: false,
      };
      await deviceAuthorizationService.save(authorization);

      const before = Date.now();

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "poll-track",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        AuthorizationPendingError,
      );

      const updated =
        await deviceAuthorizationService.getByDeviceCode("poll-track");
      expect(updated?.lastPolled instanceof Date).toBe(true);
      expect(updated!.lastPolled!.getTime() >= before).toBe(true);
    });

    it("should throw AccessDeniedError when user denied the request", async () => {
      const { grant, clientService, deviceAuthorizationService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const authorization = {
        deviceCode: new Secret("denied-code"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        denied: true,
      };
      await deviceAuthorizationService.save(authorization);

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "denied-code",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        AccessDeniedError,
        "authorization request was denied",
      );
    });

    it("should revoke denied authorization after throwing AccessDeniedError", async () => {
      const { grant, clientService, deviceAuthorizationService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const authorization = {
        deviceCode: new Secret("denied-revoke"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        denied: true,
      };
      await deviceAuthorizationService.save(authorization);

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "denied-revoke",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        AccessDeniedError,
      );

      const revoked =
        await deviceAuthorizationService.getByDeviceCode("denied-revoke");
      expect(revoked).toBe(undefined);
    });

    it("should throw SlowDownError when polling too frequently", async () => {
      const { grant, clientService, deviceAuthorizationService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const authorization = {
        deviceCode: new Secret("fast-poll-code"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        lastPolled: new Date(),
      };
      await deviceAuthorizationService.save(authorization);

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "fast-poll-code",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        SlowDownError,
        "polling too frequently",
      );
    });

    it("should increase interval by 5 seconds on slow_down per RFC 8628 Section 3.5", async () => {
      const { grant, clientService, deviceAuthorizationService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const authorization = {
        deviceCode: new Secret("interval-increase"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        lastPolled: new Date(),
      };
      await deviceAuthorizationService.save(authorization);

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "interval-increase",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        SlowDownError,
      );

      const updated =
        await deviceAuthorizationService.getByDeviceCode("interval-increase");
      expect(updated?.interval).toBe(10);
    });

    it("issues a token to only one of two concurrent polls of the same approved device_code", async () => {
      const { grant, deviceAuthorizationService } = await createGrantWithStore(
        (options) => new RacingDeviceAuthorizationService(options),
      );

      await deviceAuthorizationService.save({
        deviceCode: new Secret("raced-code"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        authorized: true,
        user: testUser,
      });

      const poll = () =>
        exchangeToken(
          grant,
          tokenRequest({
            grant_type: "urn:ietf:params:oauth:grant-type:device_code",
            device_code: "raced-code",
          }),
          testClient,
        );
      const results = await Promise.allSettled([poll(), poll()]);

      const issued = results.filter((result) => result.status === "fulfilled");
      const refused = results.filter((result) => result.status === "rejected");
      expect(issued.length).toBe(1);
      expect(refused.length).toBe(1);
      assert.instanceOf(
        (refused[0] as PromiseRejectedResult).reason,
        InvalidGrantError,
      );
    });

    it("refuses with invalid_grant when a concurrent poll consumes the device code while the poll time is being recorded", async () => {
      const { grant, deviceAuthorizationService } = await createGrantWithStore(
        (options) => new FailingPollWriteService(options),
      );
      deviceAuthorizationService.consumedByConcurrentPoll = true;

      await deviceAuthorizationService.save({
        deviceCode: new Secret("consumed-mid-poll"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
      });

      await rejection(
        () =>
          exchangeToken(
            grant,
            tokenRequest({
              grant_type: "urn:ietf:params:oauth:grant-type:device_code",
              device_code: "consumed-mid-poll",
            }),
            testClient,
          ),
        InvalidGrantError,
        "device_code already used",
      );
    });

    it("refuses with invalid_grant instead of slow_down when the device code is consumed while a throttled poll is recorded", async () => {
      const { grant, deviceAuthorizationService } = await createGrantWithStore(
        (options) => new FailingPollWriteService(options),
      );
      deviceAuthorizationService.consumedByConcurrentPoll = true;

      await deviceAuthorizationService.save({
        deviceCode: new Secret("throttled-consumed"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        lastPolled: new Date(),
      });

      await rejection(
        () =>
          exchangeToken(
            grant,
            tokenRequest({
              grant_type: "urn:ietf:params:oauth:grant-type:device_code",
              device_code: "throttled-consumed",
            }),
            testClient,
          ),
        InvalidGrantError,
        "device_code already used",
      );
    });

    it("rethrows a poll-time write failure when the device code is still stored", async () => {
      const { grant, deviceAuthorizationService } = await createGrantWithStore(
        (options) => new FailingPollWriteService(options),
      );

      await deviceAuthorizationService.save({
        deviceCode: new Secret("store-broken"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
      });

      const error = await rejection(() =>
        exchangeToken(
          grant,
          tokenRequest({
            grant_type: "urn:ietf:params:oauth:grant-type:device_code",
            device_code: "store-broken",
          }),
          testClient,
        ),
      );
      expect(error).toBe(deviceAuthorizationService.failure);
    });

    it("surfaces the write failure, not the recheck's, when the store is down", async () => {
      const { grant, deviceAuthorizationService } = await createGrantWithStore(
        (options) => new UnreachableStoreService(options),
      );
      await deviceAuthorizationService.save({
        deviceCode: new Secret("store-down"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
      });

      const error = await rejection(() =>
        exchangeToken(
          grant,
          tokenRequest({
            grant_type: "urn:ietf:params:oauth:grant-type:device_code",
            device_code: "store-down",
          }),
          testClient,
        ),
      );
      expect(
        error,
        "the recheck classifies the failure; it must never replace it",
      ).toBe(deviceAuthorizationService.writeFailure);
    });

    it("issues one token however many polls race for the same code", async () => {
      const { grant, deviceAuthorizationService } = await createGrantWithStore(
        (options) =>
          new MemoryDeviceAuthorizationService<{
            client: TestClient;
            user: TestUser;
          }>(options),
      );
      await deviceAuthorizationService.save({
        deviceCode: new Secret("five-way-race"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        authorized: true,
        user: testUser,
      });

      const poll = () =>
        exchangeToken(
          grant,
          tokenRequest({
            grant_type: "urn:ietf:params:oauth:grant-type:device_code",
            device_code: "five-way-race",
          }),
          testClient,
        );
      const results = await Promise.allSettled([
        poll(),
        poll(),
        poll(),
        poll(),
        poll(),
      ]);

      expect(
        results.filter((result) => result.status === "fulfilled").length,
        "the compare-and-delete claim admits exactly one poll at any width",
      ).toBe(1);
      for (const result of results) {
        if (result.status === "rejected") {
          assert.instanceOf(result.reason, InvalidGrantError);
        }
      }
    });

    it("does not record a poll time on the approved authorization it claims", async () => {
      const { grant, deviceAuthorizationService } = await createGrantWithStore(
        (options) => new PollWriteCountingService(options),
      );

      await deviceAuthorizationService.save({
        deviceCode: new Secret("claimed-code"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        authorized: true,
        user: testUser,
      });

      await exchangeToken(
        grant,
        tokenRequest({
          grant_type: "urn:ietf:params:oauth:grant-type:device_code",
          device_code: "claimed-code",
        }),
        testClient,
      );

      expect(deviceAuthorizationService.pollWrites).toBe(0);
    });

    it("does not record a poll time on a denied authorization it revokes", async () => {
      const { grant, deviceAuthorizationService } = await createGrantWithStore(
        (options) => new PollWriteCountingService(options),
      );

      await deviceAuthorizationService.save({
        deviceCode: new Secret("denied-poll-write"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        denied: true,
      });

      await rejection(
        () =>
          exchangeToken(
            grant,
            tokenRequest({
              grant_type: "urn:ietf:params:oauth:grant-type:device_code",
              device_code: "denied-poll-write",
            }),
            testClient,
          ),
        AccessDeniedError,
      );

      expect(deviceAuthorizationService.pollWrites).toBe(0);
    });

    it("keeps an approved device code claimable when its token cannot be saved", async () => {
      const { deviceAuthorizationService, tokenService, poll } =
        await createExchangingGrant();
      using exchange = vi.spyOn(tokenService, "exchangeDeviceCode");
      exchange.mockRejectedValueOnce(new TypeError("unpersistable token"));

      await rejection(poll(), TypeError);

      expect(
        (await deviceAuthorizationService.getByDeviceCode("exchanged-code"))
          ?.authorized,
        "a failed token write must not spend the device's approval",
      ).toBe(true);
      const token = await poll();
      expect(token.user?.id).toBe(testUser.id);
      expect(
        await deviceAuthorizationService.getByDeviceCode("exchanged-code"),
      ).toBe(undefined);
    });

    it("does not restore an authorization cancelled while its exchange was in flight", async () => {
      const { tokenService, deviceAuthorizationService, poll } =
        await createExchangingGrant();
      const byUserCode =
        await deviceAuthorizationService.getByUserCode("EXCH-1234");
      assert(byUserCode, "the approved authorization is stored");
      const saveReached = Promise.withResolvers<void>();
      const saveRelease = Promise.withResolvers<void>();
      using save = vi.spyOn(tokenService, "save");
      save.mockImplementationOnce(async () => {
        saveReached.resolve();
        await saveRelease.promise;
        throw new Error("token insert failed");
      });

      const first = poll();
      const firstSettled = first.then(
        () => undefined,
        () => undefined,
      );
      await Promise.race([saveReached.promise, firstSettled]);
      expect(
        await deviceAuthorizationService.revoke(
          deviceAuthorizationKey(byUserCode),
        ),
      ).toBe(false);
      saveRelease.resolve();
      await firstSettled;

      await rejection(
        poll(),
        InvalidGrantError,
        undefined,
        "a claim the verification page saw as gone must stay gone",
      );
    });

    it("spends the approval when no token can be issued for it", async () => {
      const { deviceAuthorizationService, poll } =
        await createExchangingGrant();
      const failure = new Error("access token could not be minted");
      using generate = vi.spyOn(tokenGenerator, "generateAccessToken");
      generate.mockRejectedValueOnce(failure);

      expect(await rejection(poll())).toBe(failure);

      expect(
        await deviceAuthorizationService.getByDeviceCode("exchanged-code"),
      ).toBe(undefined);
    });

    it("spends the approval and answers the store's error when the exchange is refused", async () => {
      const { tokenService, deviceAuthorizationService, poll } =
        await createExchangingGrant();
      using _refused = vi
        .spyOn(tokenService, "exchangeDeviceCode")
        .mockResolvedValueOnce({
          kind: "refused",
          error: new InvalidScopeError("scope no longer allowed"),
        });

      await rejection(poll(), InvalidScopeError, "scope no longer allowed");

      expect(
        await deviceAuthorizationService.getByDeviceCode("exchanged-code"),
      ).toBe(undefined);
    });

    it("still answers the store's refusal when spending the approval fails", async () => {
      const { tokenService, deviceAuthorizationService, poll } =
        await createExchangingGrant();
      using _refused = vi
        .spyOn(tokenService, "exchangeDeviceCode")
        .mockResolvedValueOnce({
          kind: "refused",
          error: new InvalidScopeError("scope no longer allowed"),
        });
      using _revoke = vi
        .spyOn(deviceAuthorizationService, "revoke")
        .mockRejectedValueOnce(new Error("store down"));
      using logged = vi.spyOn(console, "error").mockImplementation(() => {});

      await rejection(poll(), InvalidScopeError, "scope no longer allowed");

      expect(logged).toHaveBeenCalledWith(
        "[@udibo/oauth2] could not consume the device code of a refused exchange:",
        "store down",
      );
    });

    it("spends the approval when the store throws an OAuth2 client error", async () => {
      const { tokenService, deviceAuthorizationService, poll } =
        await createExchangingGrant();
      using _refused = vi
        .spyOn(tokenService, "exchangeDeviceCode")
        .mockRejectedValueOnce(new InvalidGrantError("refused by policy"));

      await rejection(poll(), InvalidGrantError, "refused by policy");

      expect(
        await deviceAuthorizationService.getByDeviceCode("exchanged-code"),
      ).toBe(undefined);
    });

    it("keeps the approval claimable when the store throws a ServerError", async () => {
      const { tokenService, deviceAuthorizationService, poll } =
        await createExchangingGrant();
      using _storeDown = vi
        .spyOn(tokenService, "exchangeDeviceCode")
        .mockRejectedValueOnce(new ServerError("database unavailable"));

      await rejection(poll(), ServerError, "database unavailable");

      expect(
        (await deviceAuthorizationService.getByDeviceCode("exchanged-code"))
          ?.authorized,
      ).toBe(true);
    });

    it("answers invalid_grant without spending anything when the store reports the code claimed", async () => {
      const { tokenService, deviceAuthorizationService, poll } =
        await createExchangingGrant();
      using _claimed = vi
        .spyOn(tokenService, "exchangeDeviceCode")
        .mockResolvedValueOnce({ kind: "claimed" });

      await rejection(poll(), InvalidGrantError, "device_code already used");

      expect(
        (await deviceAuthorizationService.getByDeviceCode("exchanged-code"))
          ?.authorized,
      ).toBe(true);
    });

    it("issues one token however many polls race an atomic exchange", async () => {
      const { tokenService, poll } = await createExchangingGrant();

      const results = await Promise.allSettled(
        Array.from({ length: 4 }, () => poll()),
      );

      const issued = results.filter((result) => result.status === "fulfilled");
      expect(issued.length).toBe(1);
      for (const result of results) {
        if (result.status === "rejected") {
          assert.instanceOf(result.reason, InvalidGrantError);
        }
      }
      const { accessToken } = (
        issued[0] as PromiseFulfilledResult<{ accessToken: Secret }>
      ).value;
      expect(
        (await tokenService.getToken(accessToken.expose()))?.accessToken,
      ).toStrictEqual(accessToken);
    });

    it("should return token when user has authorized", async () => {
      const { grant, clientService, deviceAuthorizationService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const authorization = {
        deviceCode: new Secret("approved-code"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        authorized: true,
        user: testUser,
        scope: new Scope("read write"),
      };
      await deviceAuthorizationService.save(authorization);

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "approved-code",
      });

      const token = await exchangeToken(grant, request, testClient);

      expect(typeof token.accessToken.expose()).toBe("string");
      expect(token.client.id).toBe(testClient.id);
      expect(token.user?.id).toBe(testUser.id);
      expect(token.scope?.toString()).toBe("read write");
    });

    it("should return token without scope when authorization has no scope", async () => {
      const { grant, clientService, deviceAuthorizationService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const authorization = {
        deviceCode: new Secret("no-scope-code"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        authorized: true,
        user: testUser,
      };
      await deviceAuthorizationService.save(authorization);

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "no-scope-code",
      });

      const token = await exchangeToken(grant, request, testClient);

      expect(typeof token.accessToken.expose()).toBe("string");
      expect(token.scope).toBe(undefined);
    });

    it("should include refresh token by default", async () => {
      const { grant, clientService, deviceAuthorizationService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const authorization = {
        deviceCode: new Secret("refresh-default-code"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        authorized: true,
        user: testUser,
      };
      await deviceAuthorizationService.save(authorization);

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "refresh-default-code",
      });

      const token = await exchangeToken(grant, request, testClient);

      expect("refreshToken" in token).toBe(true);
    });

    it("should not include refresh token when allowRefreshToken is false", async () => {
      const userService = new MemoryUserService();
      const clientService = new MemoryClientService({ userService });
      const deviceAuthorizationService = new MemoryDeviceAuthorizationService({
        clientService,
        userService,
      });
      const tokenService = new MemoryTokenStore({
        clientService,
        userService,
        deviceAuthorizationService,
      });

      await userService.add(testUser, "password");
      await clientService.add(testClient, "secret", testUser.id);

      const grant = withServices(
        new DeviceAuthorizationGrant<{ client: TestClient; user: TestUser }>({
          allowRefreshToken: false,
        }),
        {
          clientService,
          tokenService,
          deviceAuthorizationService,
          tokenPolicy,
          tokenGenerator,
        },
      );

      const authorization = {
        deviceCode: new Secret("no-refresh-code"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        authorized: true,
        user: testUser,
      };
      await deviceAuthorizationService.save(authorization);

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "no-refresh-code",
      });

      const token = await exchangeToken(grant, request, testClient);

      expect("refreshToken" in token).toBe(false);
    });

    it("should revoke device authorization after token issuance", async () => {
      const { grant, clientService, deviceAuthorizationService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const authorization = {
        deviceCode: new Secret("revoke-after-use"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        authorized: true,
        user: testUser,
      };
      await deviceAuthorizationService.save(authorization);

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "revoke-after-use",
      });

      await exchangeToken(grant, request, testClient);

      const revoked =
        await deviceAuthorizationService.getByDeviceCode("revoke-after-use");
      expect(revoked).toBe(undefined);
    });

    it("should save the generated token", async () => {
      const { grant, clientService, deviceAuthorizationService, tokenService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const authorization = {
        deviceCode: new Secret("save-token-code"),
        userCode: new Secret("ABCD-1234"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        interval: 5,
        authorized: true,
        user: testUser,
      };
      await deviceAuthorizationService.save(authorization);

      const request = tokenRequest({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "save-token-code",
      });

      const token = await exchangeToken(grant, request, testClient);

      const savedToken = await tokenService.getToken(
        token.accessToken.expose(),
      );
      expect(savedToken?.accessToken).toStrictEqual(token.accessToken);
    });
  });
});
