import type { CodeExchange } from "../../server/services/token.ts";
import { saveIssuedToken } from "../../server/grants/grant.ts";
import type { DeviceAuthorization } from "../../models/device-authorization.ts";
import type { Token } from "../../models/token.ts";
import type { TestClient, TestUser } from "../_test_fixtures.ts";
import { KeyedLocks } from "./_test_keyed_locks.ts";
import { memoryServices } from "./_test_memory_services.ts";
import type { MemoryClientService, MemoryUserService } from "../services.ts";
import {
  MemoryDeviceAuthorizationService,
  MemoryTokenStore,
} from "../services.ts";
import type {
  DeviceCodeExchangeBarriers,
  DeviceCodeExchangeContractServices,
} from "./device-code-exchange.ts";

type TestAuthorization = DeviceAuthorization<{
  client: TestClient;
  user: TestUser;
}>;
type TestToken = Token<{ client: TestClient; user: TestUser }>;

class SaveThenRevokeTokenService extends MemoryTokenStore<{
  client: TestClient;
  user: TestUser;
}> {
  readonly #devices: MemoryDeviceAuthorizationService<{
    client: TestClient;
    user: TestUser;
  }>;
  readonly #barriers: DeviceCodeExchangeBarriers;
  readonly #locks: KeyedLocks | undefined;
  readonly #awaitsBarrier: boolean;

  constructor(
    services: {
      clientService: MemoryClientService<{
        client: TestClient;
        user: TestUser;
      }>;
      userService: MemoryUserService<TestUser>;
    },
    devices: MemoryDeviceAuthorizationService<{
      client: TestClient;
      user: TestUser;
    }>,
    barriers: DeviceCodeExchangeBarriers,
    locks: KeyedLocks | undefined,
    awaitsBarrier: boolean,
  ) {
    super(services);
    this.#devices = devices;
    this.#barriers = barriers;
    this.#locks = locks;
    this.#awaitsBarrier = awaitsBarrier;
  }

  override readonly exchangeDeviceCode = (
    deviceCode: string,
    _authorization: TestAuthorization,
    token: TestToken,
  ): Promise<CodeExchange<TestToken>> => {
    const critical = async (): Promise<CodeExchange<TestToken>> => {
      if (!(await this.#devices.getByDeviceCode(deviceCode))) {
        return { kind: "claimed" };
      }
      if (this.#awaitsBarrier) await this.#barriers.afterClaim();
      await saveIssuedToken(this, token);
      if (!(await this.#devices.revoke({ kind: "deviceCode", deviceCode }))) {
        return { kind: "claimed" };
      }
      return { kind: "exchanged", token };
    };
    return this.#locks ? this.#locks.hold(deviceCode, critical) : critical();
  };
}

/**
 * Builds a device store and a token service whose `exchangeDeviceCode` saves
 * the token and then revokes the authorization, like a database pair that
 * commits both at the end. By default the exchange serializes on a
 * per-device-code lock and awaits the barrier inside it, which satisfies
 * `runDeviceCodeExchangeContractTests`. `{ locksDeviceCodes: false }` drops the
 * lock and the barrier, so concurrent exchanges each persist a token before
 * one wins the revoke, to prove the suite fails such a store. Adding
 * `awaitsBarrier: true` keeps the barrier without the lock, so an exchange
 * held there leaves the authorization claimable by an overlapping one.
 */
export function lockingDeviceCodeExchangeServices(
  barriers: DeviceCodeExchangeBarriers,
  shape: { locksDeviceCodes?: boolean; awaitsBarrier?: boolean } = {},
): DeviceCodeExchangeContractServices<{ client: TestClient; user: TestUser }> {
  const { userService, clientService } = memoryServices();
  const deviceAuthorizationService = new MemoryDeviceAuthorizationService<{
    client: TestClient;
    user: TestUser;
  }>({ clientService, userService });
  const tokenService = new SaveThenRevokeTokenService(
    { clientService, userService },
    deviceAuthorizationService,
    barriers,
    (shape.locksDeviceCodes ?? true) ? new KeyedLocks() : undefined,
    shape.awaitsBarrier ?? shape.locksDeviceCodes ?? true,
  );
  return {
    userService,
    clientService,
    deviceAuthorizationService,
    tokenService,
  };
}
