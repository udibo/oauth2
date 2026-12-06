import { setTimeout as delay } from "node:timers/promises";
import type { TestClient, TestUser } from "../_test_fixtures.ts";
import type { DeviceAuthorization } from "../../models/device-authorization.ts";
import {
  type DeviceAuthorizationKey,
  deviceAuthorizationKey,
} from "../../server/services/device-authorization.ts";
import type { Token } from "../../models/token.ts";
import type { TokenTypeHint } from "../../server/services/token.ts";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryDeviceAuthorizationService,
  MemoryTokenStore,
  MemoryUserService,
} from "../services.ts";
import { runAuthorizationCodeServiceContractTests } from "./authorization-code.ts";
import { runDeviceAuthorizationServiceContractTests } from "./device-authorization.ts";
import { runTokenStoreContractTests } from "./token.ts";

/**
 * Answers a claim from a read and then deletes in a separate step. Every call
 * that overlaps another reads before any of them deletes, so overlapping
 * claims of one record each answer `true` on every run.
 */
class ReadThenDelete {
  #inFlight = 0;
  #arrived: PromiseWithResolvers<void>[] = [];

  async claim(
    read: () => Promise<boolean>,
    remove: () => Promise<unknown>,
  ): Promise<boolean> {
    this.#inFlight++;
    try {
      const existed = await read();
      await this.#allRead();
      await remove();
      return existed;
    } finally {
      this.#inFlight--;
    }
  }

  #allRead(): Promise<void> {
    const arrival = Promise.withResolvers<void>();
    this.#arrived.push(arrival);
    if (this.#arrived.length === this.#inFlight) {
      for (const waiting of this.#arrived) waiting.resolve();
      this.#arrived = [];
    }
    return arrival.promise;
  }
}

type Overrides<T> = { [K in keyof T]?: T[K] | undefined };

function overridden<T extends object>(target: T, overrides: Overrides<T>): T {
  return new Proxy(target, {
    get(store, prop) {
      if (Object.hasOwn(overrides, prop)) {
        return overrides[prop as keyof T];
      }
      const value = Reflect.get(store, prop, store);
      return typeof value === "function" ? value.bind(store) : value;
    },
  });
}

type TestToken = Token<{ client: TestClient; user: TestUser }>;

function stored(
  tokens: MemoryTokenStore<{ client: TestClient; user: TestUser }>,
  value: string,
  tokenType: TokenTypeHint,
): Promise<TestToken | undefined> {
  return tokenType === "refresh_token"
    ? tokens.getRefreshToken(value)
    : tokens.getToken(value);
}

function memoryServices() {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<{
    client: TestClient;
    user: TestUser;
  }>({
    userService,
  });
  return { userService, clientService };
}

const addUser = (svc: unknown, user: TestUser, pw: string): Promise<void> =>
  (svc as MemoryUserService<TestUser>).add(user, pw);
const addClient = (svc: unknown, client: TestClient): Promise<void> =>
  (svc as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
    client,
  );

/**
 * Refuses a claim through an object an earlier claim already holds, before
 * reading, then reads and deletes like {@link ReadThenDelete}. Callers that share one record see a
 * single `true`; callers that each read their own copy, as overlapping
 * requests do, each answer `true`.
 */
class MarksHandedRecord {
  #marked = new WeakSet<object>();
  #claims = new ReadThenDelete();

  async claim(
    record: object | string,
    read: () => Promise<boolean>,
    remove: () => Promise<unknown>,
  ): Promise<boolean> {
    if (typeof record !== "object") return this.#claims.claim(read, remove);
    if (this.#marked.has(record)) return false;
    this.#marked.add(record);
    const claimed = await this.#claims.claim(read, remove);
    if (!claimed) this.#marked.delete(record);
    return claimed;
  }
}

type TestDeviceAuthorization = DeviceAuthorization<{
  client: TestClient;
  user: TestUser;
}>;

function lookUpDevice(
  devices: MemoryDeviceAuthorizationService<{
    client: TestClient;
    user: TestUser;
  }>,
  key: DeviceAuthorizationKey,
): Promise<TestDeviceAuthorization | undefined> {
  return key.kind === "deviceCode"
    ? devices.getByDeviceCode(key.deviceCode)
    : devices.getByUserCode(key.userCode);
}

function savedFor(
  saved: Map<string, TestDeviceAuthorization>,
  key: DeviceAuthorizationKey,
): TestDeviceAuthorization {
  const full =
    key.kind === "deviceCode"
      ? saved.get(`device:${key.deviceCode}`)
      : saved.get(`user:${key.userCode}`);
  if (!full) throw new Error("the fixture saw no save for this record");
  return full;
}

interface DeviceClaim {
  claim(
    record: object | string,
    read: () => Promise<boolean>,
    write: () => Promise<unknown>,
  ): Promise<boolean>;
}

function readThenWrite(): DeviceClaim {
  const claims = new ReadThenDelete();
  return { claim: (_record, read, write) => claims.claim(read, write) };
}

/**
 * How long a faulty `approve` takes between its read and its write, like a
 * store that answers from one round trip and writes in a second.
 */
const WRITE_LATENCY_MS = 20;

function isPending(current: TestDeviceAuthorization | undefined): boolean {
  return (
    current !== undefined &&
    !current.authorized &&
    !current.denied &&
    current.expiresAt.getTime() > Date.now()
  );
}

/**
 * A device store over the Memory one whose `revoke` (`fault: "revoke"`) or
 * `approve` (`fault: "approve"`) reads the stored state and then writes in a
 * separate step, through `claims`. Its `approve` overwrites the record after
 * {@link WRITE_LATENCY_MS}, so the last of several overlapping approvals
 * decides the bound user, and an approval that overlaps a claim restores the
 * claimed record. Only the records `faultyFor` picks take the faulty path; the
 * rest go straight to the atomic Memory store.
 */
function deviceServicesWithFaulty(
  fault: "revoke" | "approve",
  claims: DeviceClaim,
  faultyFor: (key: DeviceAuthorizationKey) => boolean = () => true,
) {
  const services = memoryServices();
  const devices = new MemoryDeviceAuthorizationService<{
    client: TestClient;
    user: TestUser;
  }>(services);
  const saved = new Map<string, TestDeviceAuthorization>();
  const deviceAuthorizationService = overridden(
    devices,
    fault === "revoke"
      ? {
          revoke: (key) =>
            !faultyFor(key)
              ? devices.revoke(key)
              : claims.claim(
                  key,
                  async () => (await lookUpDevice(devices, key)) !== undefined,
                  () => devices.revoke(key),
                ),
        }
      : {
          save: (authorization) => {
            saved.set(
              `device:${authorization.deviceCode.expose()}`,
              authorization,
            );
            saved.set(`user:${authorization.userCode.expose()}`, authorization);
            return devices.save(authorization);
          },
          approve: async (key, user, scope) => {
            if (!faultyFor(key)) {
              return devices.approve(key, user, scope);
            }
            const full = savedFor(saved, key);
            let pending = false;
            const approved = await claims.claim(
              key,
              async () => {
                pending = isPending(await lookUpDevice(devices, key));
                return pending;
              },
              async () => {
                if (!pending) return;
                await delay(WRITE_LATENCY_MS);
                await devices.revoke(deviceAuthorizationKey(full));
                await devices.save({
                  ...full,
                  authorized: true,
                  user,
                  scope: scope === undefined ? full.scope : scope,
                });
              },
            );
            if (!approved) {
              throw new Error("approve: device authorization is not pending");
            }
            return {
              ...full,
              authorized: true,
              user,
              scope: scope === undefined ? full.scope : scope,
            };
          },
        },
  );
  return { ...services, deviceAuthorizationService };
}

/**
 * A device store over the Memory one whose `approve` checks that the
 * authorization is pending with a read and, {@link WRITE_LATENCY_MS} later,
 * writes as an upsert: when the record is gone by then, it saves it again as
 * approved. Its `revoke` is the atomic Memory one.
 */
function deviceServicesWhoseApproveUpserts() {
  const services = memoryServices();
  const devices = new MemoryDeviceAuthorizationService<{
    client: TestClient;
    user: TestUser;
  }>(services);
  const saved = new Map<string, TestDeviceAuthorization>();
  const deviceAuthorizationService = overridden(devices, {
    save: (authorization) => {
      saved.set(`device:${authorization.deviceCode.expose()}`, authorization);
      saved.set(`user:${authorization.userCode.expose()}`, authorization);
      return devices.save(authorization);
    },
    approve: async (key, user, scope) => {
      const full = savedFor(saved, key);
      if (!isPending(await lookUpDevice(devices, key))) {
        throw new Error("approve: device authorization is not pending");
      }
      await delay(WRITE_LATENCY_MS);
      if ((await lookUpDevice(devices, key)) !== undefined) {
        return devices.approve(key, user, scope);
      }
      const restored = {
        ...full,
        authorized: true,
        user,
        scope: scope === undefined ? full.scope : scope,
      };
      await devices.save(restored);
      return restored;
    },
  });
  return { ...services, deviceAuthorizationService };
}

const fault = process.env.CLAIM_FAULT;

if (fault === "code-revoke") {
  runAuthorizationCodeServiceContractTests<{
    client: TestClient;
    user: TestUser;
  }>({
    describeName: "a code store whose revoke reads then deletes",
    makeServices: () => {
      const services = memoryServices();
      const codes = new MemoryAuthorizationCodeService<{
        client: TestClient;
        user: TestUser;
      }>(services);
      const claims = new ReadThenDelete();
      const authorizationCodeService = overridden(codes, {
        revoke: (code) =>
          claims.claim(
            async () => (await codes.get(code)) !== undefined,
            () => codes.revoke(code),
          ),
      });
      return { ...services, authorizationCodeService };
    },
    addUser,
    addClient,
  });
} else if (fault === "code-revoke-answers-saved") {
  runAuthorizationCodeServiceContractTests<{
    client: TestClient;
    user: TestUser;
  }>({
    describeName:
      "a code store whose revoke answers whether the code was saved",
    makeServices: () => {
      const services = memoryServices();
      const codes = new MemoryAuthorizationCodeService<{
        client: TestClient;
        user: TestUser;
      }>(services);
      const saved = new Set<string>();
      const authorizationCodeService = overridden(codes, {
        save: (authorizationCode) => {
          saved.add(authorizationCode.code.expose());
          return codes.save(authorizationCode);
        },
        revoke: async (code) => {
          await codes.revoke(code);
          return saved.has(code);
        },
      });
      return { ...services, authorizationCodeService };
    },
    addUser,
    addClient,
  });
} else if (fault === "device-revoke") {
  runDeviceAuthorizationServiceContractTests<{
    client: TestClient;
    user: TestUser;
  }>({
    describeName: "a device store whose revoke reads then deletes",
    makeServices: () => deviceServicesWithFaulty("revoke", readThenWrite()),
    addUser,
    addClient,
  });
} else if (fault === "device-revoke-marks-record") {
  runDeviceAuthorizationServiceContractTests<{
    client: TestClient;
    user: TestUser;
  }>({
    describeName: "a device store whose revoke marks the record it was handed",
    makeServices: () =>
      deviceServicesWithFaulty("revoke", new MarksHandedRecord()),
    addUser,
    addClient,
  });
} else if (fault === "device-revoke-device-code-records") {
  runDeviceAuthorizationServiceContractTests<{
    client: TestClient;
    user: TestUser;
  }>({
    describeName:
      "a device store whose revoke reads then deletes only for device-code records",
    makeServices: () =>
      deviceServicesWithFaulty(
        "revoke",
        readThenWrite(),
        (key) => key.kind === "deviceCode",
      ),
    addUser,
    addClient,
  });
} else if (fault === "device-approve-user-code-records") {
  runDeviceAuthorizationServiceContractTests<{
    client: TestClient;
    user: TestUser;
  }>({
    describeName:
      "a device store whose approve reads then writes only for user-code records",
    makeServices: () =>
      deviceServicesWithFaulty(
        "approve",
        readThenWrite(),
        (key) => key.kind === "userCode",
      ),
    addUser,
    addClient,
  });
} else if (fault === "device-approve") {
  runDeviceAuthorizationServiceContractTests<{
    client: TestClient;
    user: TestUser;
  }>({
    describeName: "a device store whose approve reads then writes",
    makeServices: () => deviceServicesWithFaulty("approve", readThenWrite()),
    addUser,
    addClient,
  });
} else if (fault === "device-approve-marks-record") {
  runDeviceAuthorizationServiceContractTests<{
    client: TestClient;
    user: TestUser;
  }>({
    describeName: "a device store whose approve marks the record it was handed",
    makeServices: () =>
      deviceServicesWithFaulty("approve", new MarksHandedRecord()),
    addUser,
    addClient,
  });
} else if (fault === "device-approve-restores-claimed") {
  runDeviceAuthorizationServiceContractTests<{
    client: TestClient;
    user: TestUser;
  }>({
    describeName: "a device store whose approve restores a claimed record",
    makeServices: deviceServicesWhoseApproveUpserts,
    addUser,
    addClient,
  });
} else {
  runTokenStoreContractTests<{ client: TestClient; user: TestUser }>({
    describeName: "a token store whose revoke reads then deletes",
    makeServices: () => {
      const services = memoryServices();
      const tokens = new MemoryTokenStore<{
        client: TestClient;
        user: TestUser;
      }>(services);
      const claims = new ReadThenDelete();
      const tokenService = overridden(tokens, {
        revoke: (value: string, tokenType: TokenTypeHint) =>
          claims.claim(
            async () => (await stored(tokens, value, tokenType)) !== undefined,
            () => tokens.revoke(value, tokenType),
          ),
      });
      return { ...services, tokenService };
    },
    addUser,
    addClient,
  });
}
