import type { TestClient, TestUser } from "../_test_fixtures.ts";
import type { DeviceAuthorization } from "../../models/device-authorization.ts";
import type { BasicScope } from "../../models/scope.ts";
import type { Token } from "../../models/token.ts";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryDeviceAuthorizationService,
  MemoryTokenService,
  MemoryUserService,
} from "../services.ts";
import { runAuthorizationCodeServiceContractTests } from "./authorization-code.ts";
import { runDeviceAuthorizationServiceContractTests } from "./device-authorization.ts";
import { runTokenServiceContractTests } from "./token.ts";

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

type TestToken = Token<TestClient, TestUser, BasicScope>;

function stored(
  tokens: MemoryTokenService<TestClient, TestUser>,
  token: TestToken | string,
  hint?: string | null,
): Promise<TestToken | undefined> {
  if (typeof token === "string") {
    return hint === "refresh_token"
      ? tokens.getRefreshToken(token)
      : tokens.getToken(token);
  }
  return "refreshToken" in token && typeof token.refreshToken === "string"
    ? tokens.getRefreshToken(token.refreshToken)
    : tokens.getToken(token.accessToken);
}

function memoryServices() {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<TestClient, TestUser>(
    userService,
  );
  return { userService, clientService };
}

const addUser = (svc: unknown, user: TestUser, pw: string): Promise<void> =>
  (svc as MemoryUserService<TestUser>).add(user, pw);
const addClient = (svc: unknown, client: TestClient): Promise<void> =>
  (svc as MemoryClientService<TestClient, TestUser>).add(client);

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

type TestDeviceAuthorization = DeviceAuthorization<
  TestClient,
  TestUser,
  BasicScope
>;

function lookUpDevice(
  devices: MemoryDeviceAuthorizationService<TestClient, TestUser>,
  authorization: TestDeviceAuthorization | string,
): Promise<TestDeviceAuthorization | undefined> {
  if (typeof authorization === "string") {
    return devices.getByDeviceCode(authorization);
  }
  return authorization.deviceCode
    ? devices.getByDeviceCode(authorization.deviceCode)
    : devices.getByUserCode(authorization.userCode);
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
 * Counts overlapping calls. {@link InFlight.settled} waits a microtask first,
 * so every caller a synchronous loop starts has entered before it checks.
 */
class InFlight {
  #count = 0;
  #waiting: PromiseWithResolvers<void>[] = [];

  enter(): void {
    this.#count++;
  }

  leave(): void {
    this.#count--;
    if (this.#count > 0) return;
    for (const waiting of this.#waiting) waiting.resolve();
    this.#waiting = [];
  }

  async settled(): Promise<void> {
    await Promise.resolve();
    while (this.#count > 0) {
      const waiting = Promise.withResolvers<void>();
      this.#waiting.push(waiting);
      await waiting.promise;
    }
  }
}

/**
 * A device store over the Memory one whose `revoke` (`fault: "revoke"`) or
 * `approve` (`fault: "approve"`) reads the stored state and then writes in a
 * separate step, through `claims`. Its `approve` overwrites the record, so
 * the last of several overlapping approvals decides the bound user, and an
 * approval that overlaps a claim writes after the claim, restoring the record.
 * Only the records `faultyFor` picks take the faulty path; the rest go
 * straight to the atomic Memory store.
 */
function deviceServicesWithFaulty(
  fault: "revoke" | "approve",
  claims: DeviceClaim,
  faultyFor: (
    authorization: TestDeviceAuthorization | string,
  ) => boolean = () => true,
) {
  const services = memoryServices();
  const devices = new MemoryDeviceAuthorizationService<TestClient, TestUser>(
    services,
  );
  const saved = new Map<string, TestDeviceAuthorization>();
  const reading = new InFlight();
  const revoking = new InFlight();
  const remembered = (authorization: TestDeviceAuthorization) => {
    const full =
      saved.get(`device:${authorization.deviceCode}`) ??
      saved.get(`user:${authorization.userCode}`);
    if (!full) throw new Error("the fixture saw no save for this record");
    return full;
  };
  const deviceAuthorizationService = overridden(
    devices,
    fault === "revoke"
      ? {
          revoke: (authorization) =>
            !faultyFor(authorization)
              ? devices.revoke(authorization)
              : claims.claim(
                  authorization,
                  async () =>
                    (await lookUpDevice(devices, authorization)) !== undefined,
                  () => devices.revoke(authorization),
                ),
        }
      : {
          save: (authorization) => {
            saved.set(`device:${authorization.deviceCode}`, authorization);
            saved.set(`user:${authorization.userCode}`, authorization);
            return devices.save(authorization);
          },
          revoke: async (authorization) => {
            revoking.enter();
            try {
              await reading.settled();
              return await devices.revoke(authorization);
            } finally {
              revoking.leave();
            }
          },
          approve: async (authorization, user, scope) => {
            if (!faultyFor(authorization)) {
              return devices.approve(authorization, user, scope);
            }
            const full = remembered(authorization);
            let pending = false;
            let read = false;
            const doneReading = () => {
              if (read) return;
              read = true;
              reading.leave();
            };
            reading.enter();
            const approved = await claims.claim(
              authorization,
              async () => {
                const current = await lookUpDevice(devices, authorization);
                doneReading();
                pending =
                  current !== undefined &&
                  !current.authorized &&
                  !current.denied &&
                  current.expiresAt.getTime() > Date.now();
                return pending;
              },
              async () => {
                if (!pending) return;
                await revoking.settled();
                await devices.revoke(full.deviceCode);
                await devices.save({
                  ...full,
                  authorized: true,
                  user,
                  scope: scope === undefined ? full.scope : scope,
                });
              },
            );
            doneReading();
            if (!approved) {
              throw new Error("approve: device authorization is not pending");
            }
            return {
              ...authorization,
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
 * authorization is pending with a read, then writes as an upsert: when the
 * record is gone by the time it writes, it saves it again as approved. Its
 * atomic `revoke` waits until every overlapping `approve` has read, and each
 * `approve` waits for overlapping revokes to finish before it writes, so an
 * approval racing a claim always restores the claimed record.
 */
function deviceServicesWhoseApproveUpserts() {
  const services = memoryServices();
  const devices = new MemoryDeviceAuthorizationService<TestClient, TestUser>(
    services,
  );
  const saved = new Map<string, TestDeviceAuthorization>();
  const reading = new InFlight();
  const revoking = new InFlight();
  const deviceAuthorizationService = overridden(devices, {
    save: (authorization) => {
      saved.set(`device:${authorization.deviceCode}`, authorization);
      saved.set(`user:${authorization.userCode}`, authorization);
      return devices.save(authorization);
    },
    revoke: async (authorization) => {
      revoking.enter();
      try {
        await reading.settled();
        return await devices.revoke(authorization);
      } finally {
        revoking.leave();
      }
    },
    approve: async (authorization, user, scope) => {
      const full =
        saved.get(`device:${authorization.deviceCode}`) ??
        saved.get(`user:${authorization.userCode}`);
      if (!full) throw new Error("the fixture saw no save for this record");
      reading.enter();
      let pending: boolean;
      try {
        const current = await lookUpDevice(devices, authorization);
        pending =
          current !== undefined &&
          !current.authorized &&
          !current.denied &&
          current.expiresAt.getTime() > Date.now();
      } finally {
        reading.leave();
      }
      if (!pending) {
        throw new Error("approve: device authorization is not pending");
      }
      await revoking.settled();
      if ((await lookUpDevice(devices, authorization)) !== undefined) {
        return devices.approve(authorization, user, scope);
      }
      const restored = {
        ...full,
        authorized: true,
        user,
        scope: scope === undefined ? full.scope : scope,
      };
      await devices.save(restored);
      return {
        ...authorization,
        authorized: true,
        user,
        scope: restored.scope,
      };
    },
  });
  return { ...services, deviceAuthorizationService };
}

const fault = process.env.CLAIM_FAULT;

if (fault === "code-revoke") {
  runAuthorizationCodeServiceContractTests<TestClient, TestUser>({
    describeName: "a code store whose revoke reads then deletes",
    makeServices: () => {
      const services = memoryServices();
      const codes = new MemoryAuthorizationCodeService<TestClient, TestUser>(
        services,
      );
      const claims = new ReadThenDelete();
      const authorizationCodeService = overridden(codes, {
        revoke: (authorizationCode) =>
          claims.claim(
            async () =>
              (await codes.get(
                typeof authorizationCode === "string"
                  ? authorizationCode
                  : authorizationCode.code,
              )) !== undefined,
            () => codes.revoke(authorizationCode),
          ),
      });
      return { ...services, authorizationCodeService };
    },
    addUser,
    addClient,
  });
} else if (fault === "code-revoke-marks-record") {
  runAuthorizationCodeServiceContractTests<TestClient, TestUser>({
    describeName: "a code store whose revoke marks the record it was handed",
    makeServices: () => {
      const services = memoryServices();
      const codes = new MemoryAuthorizationCodeService<TestClient, TestUser>(
        services,
      );
      const claims = new MarksHandedRecord();
      const authorizationCodeService = overridden(codes, {
        revoke: (authorizationCode) =>
          claims.claim(
            authorizationCode,
            async () =>
              (await codes.get(
                typeof authorizationCode === "string"
                  ? authorizationCode
                  : authorizationCode.code,
              )) !== undefined,
            () => codes.revoke(authorizationCode),
          ),
      });
      return { ...services, authorizationCodeService };
    },
    addUser,
    addClient,
  });
} else if (fault === "token-revoke-marks-record") {
  runTokenServiceContractTests<TestClient, TestUser>({
    describeName:
      "a token store without rotate or revokeRotated whose revoke marks the record it was handed",
    makeServices: () => {
      const services = memoryServices();
      const tokens = new MemoryTokenService<TestClient, TestUser>(services);
      const claims = new MarksHandedRecord();
      const tokenService = overridden(tokens, {
        rotate: undefined,
        revokeRotated: undefined,
        revoke: ((token: TestToken | string, hint?: string | null) =>
          claims.claim(
            token,
            async () => (await stored(tokens, token, hint)) !== undefined,
            () =>
              typeof token === "string"
                ? tokens.revoke(token, hint)
                : tokens.revoke(token),
          )) as typeof tokens.revoke,
      });
      return { ...services, tokenService };
    },
    addUser,
    addClient,
  });
} else if (fault === "token-revoke-rotated-marks-record") {
  runTokenServiceContractTests<TestClient, TestUser>({
    describeName:
      "a token store without rotate whose revokeRotated marks the record it was handed",
    makeServices: () => {
      const services = memoryServices();
      const tokens = new MemoryTokenService<TestClient, TestUser>(services);
      const claims = new MarksHandedRecord();
      const tokenService = overridden(tokens, {
        rotate: undefined,
        revokeRotated: (token) =>
          claims.claim(
            token,
            async () =>
              (await tokens.getRefreshToken(token.refreshToken)) !== undefined,
            () => tokens.revokeRotated(token),
          ),
      });
      return { ...services, tokenService };
    },
    addUser,
    addClient,
  });
} else if (fault === "code-revoke-answers-saved") {
  runAuthorizationCodeServiceContractTests<TestClient, TestUser>({
    describeName:
      "a code store whose revoke answers whether the code was saved",
    makeServices: () => {
      const services = memoryServices();
      const codes = new MemoryAuthorizationCodeService<TestClient, TestUser>(
        services,
      );
      const saved = new Set<string>();
      const authorizationCodeService = overridden(codes, {
        save: (authorizationCode) => {
          saved.add(authorizationCode.code);
          return codes.save(authorizationCode);
        },
        revoke: async (authorizationCode) => {
          const code =
            typeof authorizationCode === "string"
              ? authorizationCode
              : authorizationCode.code;
          await codes.revoke(code);
          return saved.has(code);
        },
      });
      return { ...services, authorizationCodeService };
    },
    addUser,
    addClient,
  });
} else if (fault === "token-revoke-with-rotate") {
  runTokenServiceContractTests<TestClient, TestUser>({
    describeName:
      "a token store with an atomic rotate whose revoke reads then deletes",
    makeServices: () => {
      const services = memoryServices();
      const tokens = new MemoryTokenService<TestClient, TestUser>(services);
      const claims = new ReadThenDelete();
      const tokenService = overridden(tokens, {
        revoke: ((token: TestToken | string, hint?: string | null) =>
          claims.claim(
            async () => (await stored(tokens, token, hint)) !== undefined,
            () =>
              typeof token === "string"
                ? tokens.revoke(token, hint)
                : tokens.revoke(token),
          )) as typeof tokens.revoke,
      });
      return { ...services, tokenService };
    },
    addUser,
    addClient,
  });
} else if (fault === "token-revoke-rotated-answers-saved") {
  runTokenServiceContractTests<TestClient, TestUser>({
    describeName:
      "a token store without rotate whose revokeRotated answers whether the token was saved",
    makeServices: () => {
      const services = memoryServices();
      const tokens = new MemoryTokenService<TestClient, TestUser>(services);
      const saved = new Set<string>();
      const tokenService = overridden(tokens, {
        rotate: undefined,
        save: ((token: TestToken) => {
          if (
            "refreshToken" in token &&
            typeof token.refreshToken === "string"
          ) {
            saved.add(token.refreshToken);
          }
          return tokens.save(token);
        }) as typeof tokens.save,
        revokeRotated: async (token) => {
          await tokens.revokeRotated(token);
          return saved.has(token.refreshToken);
        },
      });
      return { ...services, tokenService };
    },
    addUser,
    addClient,
  });
} else if (fault === "device-revoke") {
  runDeviceAuthorizationServiceContractTests<TestClient, TestUser>({
    describeName: "a device store whose revoke reads then deletes",
    makeServices: () => deviceServicesWithFaulty("revoke", readThenWrite()),
    addUser,
    addClient,
  });
} else if (fault === "device-revoke-marks-record") {
  runDeviceAuthorizationServiceContractTests<TestClient, TestUser>({
    describeName: "a device store whose revoke marks the record it was handed",
    makeServices: () =>
      deviceServicesWithFaulty("revoke", new MarksHandedRecord()),
    addUser,
    addClient,
  });
} else if (fault === "device-revoke-device-code-records") {
  runDeviceAuthorizationServiceContractTests<TestClient, TestUser>({
    describeName:
      "a device store whose revoke reads then deletes only for device-code records",
    makeServices: () =>
      deviceServicesWithFaulty(
        "revoke",
        readThenWrite(),
        (authorization) =>
          typeof authorization === "object" && authorization.deviceCode !== "",
      ),
    addUser,
    addClient,
  });
} else if (fault === "device-approve-user-code-records") {
  runDeviceAuthorizationServiceContractTests<TestClient, TestUser>({
    describeName:
      "a device store whose approve reads then writes only for user-code records",
    makeServices: () =>
      deviceServicesWithFaulty(
        "approve",
        readThenWrite(),
        (authorization) =>
          typeof authorization === "object" && authorization.deviceCode === "",
      ),
    addUser,
    addClient,
  });
} else if (fault === "device-approve") {
  runDeviceAuthorizationServiceContractTests<TestClient, TestUser>({
    describeName: "a device store whose approve reads then writes",
    makeServices: () => deviceServicesWithFaulty("approve", readThenWrite()),
    addUser,
    addClient,
  });
} else if (fault === "device-approve-marks-record") {
  runDeviceAuthorizationServiceContractTests<TestClient, TestUser>({
    describeName: "a device store whose approve marks the record it was handed",
    makeServices: () =>
      deviceServicesWithFaulty("approve", new MarksHandedRecord()),
    addUser,
    addClient,
  });
} else if (fault === "device-approve-restores-claimed") {
  runDeviceAuthorizationServiceContractTests<TestClient, TestUser>({
    describeName: "a device store whose approve restores a claimed record",
    makeServices: deviceServicesWhoseApproveUpserts,
    addUser,
    addClient,
  });
} else {
  runTokenServiceContractTests<TestClient, TestUser>({
    describeName:
      fault === "token-revoke-rotated"
        ? "a token store without rotate whose revokeRotated reads then deletes"
        : "a token store without rotate or revokeRotated whose revoke reads then deletes",
    makeServices: () => {
      const services = memoryServices();
      const tokens = new MemoryTokenService<TestClient, TestUser>(services);
      const claims = new ReadThenDelete();
      const tokenService = overridden(
        tokens,
        fault === "token-revoke-rotated"
          ? {
              rotate: undefined,
              revokeRotated: (token) =>
                claims.claim(
                  async () =>
                    (await tokens.getRefreshToken(token.refreshToken)) !==
                    undefined,
                  () => tokens.revokeRotated(token),
                ),
            }
          : {
              rotate: undefined,
              revokeRotated: undefined,
              revoke: ((token: TestToken | string, hint?: string | null) =>
                claims.claim(
                  async () => (await stored(tokens, token, hint)) !== undefined,
                  () =>
                    typeof token === "string"
                      ? tokens.revoke(token, hint)
                      : tokens.revoke(token),
                )) as typeof tokens.revoke,
            },
      );
      return { ...services, tokenService };
    },
    addUser,
    addClient,
  });
}
