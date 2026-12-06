import { setTimeout as delay } from "node:timers/promises";
import { deviceAuthorizationKey } from "../../server/services/device-authorization.ts";
import type { TestClient, TestUser } from "../_test_fixtures.ts";
import {
  MemoryClientService,
  MemoryDeviceAuthorizationService,
  MemoryTokenStore,
  MemoryUserService,
} from "../services.ts";
import {
  type DeviceCodeExchangeContractServices,
  runDeviceCodeExchangeContractTests,
} from "./device-code-exchange.ts";

type App = { client: TestClient; user: TestUser };

function memoryServices(): DeviceCodeExchangeContractServices<App> {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<App>({ userService });
  const deviceAuthorizationService = new MemoryDeviceAuthorizationService<App>({
    clientService,
    userService,
  });
  const tokenService = new MemoryTokenStore<App>({
    clientService,
    userService,
    deviceAuthorizationService,
  });
  return {
    userService,
    clientService,
    deviceAuthorizationService,
    tokenService,
  };
}

const common = {
  exchangeAwaitsBarrier: false,
  makeServices: memoryServices,
  addUser: (svc: unknown, user: TestUser, pw: string) =>
    (svc as MemoryUserService<TestUser>).add(user, pw),
  addClient: (svc: unknown, client: TestClient) =>
    (svc as MemoryClientService<App>).add(client),
};

runDeviceCodeExchangeContractTests<App>({
  ...common,
  describeName: "a durable device store that keeps approvals in each handle",
  openHandle: () => memoryServices(),
});

runDeviceCodeExchangeContractTests<App>({
  ...common,
  describeName:
    "a durable store whose exchange reads the authorization, yields, then deletes it",
  openHandle: (services) => ({
    ...services,
    tokenService: Object.assign(Object.create(services.tokenService), {
      exchangeDeviceCode: async (
        deviceCode: string,
        _authorization: unknown,
        token: Parameters<typeof services.tokenService.save>[0],
      ) => {
        const found =
          await services.deviceAuthorizationService.getByDeviceCode(deviceCode);
        if (!found) return { kind: "claimed" as const };
        await delay(1);
        await services.deviceAuthorizationService.revoke(
          deviceAuthorizationKey(found),
        );
        return {
          kind: "exchanged" as const,
          token: await services.tokenService.save(token),
        };
      },
    }),
  }),
});
