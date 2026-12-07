import { Secret } from "../../models/secret.ts";
import { setTimeout as delay } from "node:timers/promises";
import type { TestClient, TestUser } from "../_test_fixtures.ts";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
} from "../services.ts";
import {
  type CodeExchangeContractServices,
  runCodeExchangeContractTests,
} from "./code-exchange.ts";

type App = { client: TestClient; user: TestUser };

function memoryServices(): CodeExchangeContractServices<App> {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<App>({ userService });
  const authorizationCodeService = new MemoryAuthorizationCodeService<App>({
    clientService,
    userService,
  });
  const tokenService = new MemoryTokenStore<App>({
    clientService,
    userService,
    authorizationCodeService,
  });
  return { userService, clientService, authorizationCodeService, tokenService };
}

const common = {
  exchangeAwaitsBarrier: false,
  makeServices: memoryServices,
  addUser: (svc: unknown, user: TestUser, pw: string) =>
    (svc as MemoryUserService<TestUser>).add(user, pw),
  addClient: (svc: unknown, client: TestClient) =>
    (svc as MemoryClientService<App>).add(client),
};

runCodeExchangeContractTests<App>({
  ...common,
  describeName: "a durable code store that keeps codes in each handle",
  openHandle: () => memoryServices(),
});

runCodeExchangeContractTests<App>({
  ...common,
  describeName:
    "a durable store whose exchange reads the code, yields, then deletes it",
  openHandle: (services) => ({
    ...services,
    tokenService: Object.assign(Object.create(services.tokenService), {
      exchangeCode: async (
        code: string,
        _authorizationCode: unknown,
        token: Parameters<typeof services.tokenService.save>[0],
      ) => {
        if (!(await services.authorizationCodeService.get(code))) {
          return { kind: "claimed" as const };
        }
        await delay(1);
        await services.authorizationCodeService.revoke(code);
        return {
          kind: "exchanged" as const,
          token: await services.tokenService.save({
            ...token,
            code: new Secret(code),
          }),
        };
      },
    }),
  }),
});
