import { setTimeout as delay } from "node:timers/promises";
import type { RefreshToken } from "../../models/token.ts";
import type { TestClient, TestUser } from "../_test_fixtures.ts";
import {
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
} from "../services.ts";
import {
  runTokenRotationContractTests,
  type TokenRotationContractServices,
} from "./token-rotation.ts";

type App = { client: TestClient; user: TestUser };

function memoryServices(): TokenRotationContractServices<App> {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<App>({ userService });
  const tokenService = new MemoryTokenStore<App>({
    clientService,
    userService,
  });
  return { userService, clientService, tokenService };
}

function overriding<T extends object>(target: T, overrides: Partial<T>): T {
  return new Proxy(target, {
    get(store, property) {
      if (property in overrides) {
        return overrides[property as keyof T];
      }
      const value = Reflect.get(store, property, store);
      return typeof value === "function" ? value.bind(store) : value;
    },
  });
}

const common = {
  rotateAwaitsBarrier: false,
  makeServices: memoryServices,
  addUser: (svc: unknown, user: TestUser, pw: string) =>
    (svc as MemoryUserService<TestUser>).add(user, pw),
  addClient: (svc: unknown, client: TestClient) =>
    (svc as MemoryClientService<App>).add(client),
};

runTokenRotationContractTests<App>({
  ...common,
  describeName:
    "a durable token store that keeps refresh tokens in each handle",
  openHandle: () => memoryServices(),
});

runTokenRotationContractTests<App>({
  ...common,
  describeName:
    "a durable store whose rotate reads the parent, yields, then revokes it",
  openHandle: (services) => ({
    ...services,
    tokenService: overriding(services.tokenService, {
      rotate: async (
        current: RefreshToken<App>,
        next: RefreshToken<App>,
      ): Promise<RefreshToken<App> | undefined> => {
        if (
          !(await services.tokenService.getRefreshToken(
            current.refreshToken.expose(),
          ))
        ) {
          return undefined;
        }
        await delay(1);
        await services.tokenService.revoke(
          current.refreshToken.expose(),
          "refresh_token",
        );
        return await services.tokenService.saveRefreshToken(next);
      },
    }),
  }),
});
