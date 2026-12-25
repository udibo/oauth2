import type { AuthorizationCode } from "../../models/authorization-code.ts";
import type { Token } from "../../models/token.ts";
import type { TestClient, TestUser } from "../_test_fixtures.ts";
import {
  MemoryAuthorizationCodeService,
  MemoryTokenStore,
} from "../services.ts";
import { addClient, addUser, memoryServices } from "./_test_memory_services.ts";
import { runCodeExchangeContractTests } from "./code-exchange.ts";

type TestToken = Token<{ client: TestClient; user: TestUser }>;

class UnboundTokenService extends MemoryTokenStore<{
  client: TestClient;
  user: TestUser;
}> {
  override revokeCode(code: string, client?: TestClient): Promise<boolean> {
    return super.revokeCode(code, client);
  }
}

function makeServices() {
  const { userService, clientService } = memoryServices();
  const authorizationCodeService = new MemoryAuthorizationCodeService<{
    client: TestClient;
    user: TestUser;
  }>({ clientService, userService });
  const memory = new UnboundTokenService({
    clientService,
    userService,
    authorizationCodeService,
  });
  const exchangeCode = memory.exchangeCode.bind(memory);
  const tokenService = new Proxy(memory, {
    get(target, prop) {
      if (prop === "exchangeCode") {
        return async (
          code: string,
          authorizationCode: AuthorizationCode<{
            client: TestClient;
            user: TestUser;
          }>,
          token: TestToken,
        ) =>
          exchangeCode(code, authorizationCode, {
            ...token,
            codeVerifierHash: undefined,
          });
      }
      const value = Reflect.get(target, prop, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  return {
    userService,
    clientService,
    authorizationCodeService,
    tokenService,
  };
}

runCodeExchangeContractTests<{ client: TestClient; user: TestUser }>({
  describeName: "a paired store that drops the verifier",
  exchangeAwaitsBarrier: false,
  makeServices,
  addUser,
  addClient,
});

runCodeExchangeContractTests<{ client: TestClient; user: TestUser }>({
  describeName: "a paired store that drops the verifier, opted out",
  exchangeAwaitsBarrier: false,
  revokeCodeChecksVerifier: false,
  makeServices,
  addUser,
  addClient,
});
