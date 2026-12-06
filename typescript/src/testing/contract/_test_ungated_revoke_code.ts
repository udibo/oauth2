import type { TestClient, TestUser } from "../_test_fixtures.ts";
import {
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
} from "../services.ts";
import { runTokenStoreContractTests } from "./token.ts";

class UngatedTokenService extends MemoryTokenStore<{
  client: TestClient;
  user: TestUser;
}> {
  override revokeCode(
    code: string,
    _client?: TestClient,
    codeVerifierHash?: string,
  ): Promise<boolean> {
    return super.revokeCode(code, undefined, codeVerifierHash);
  }
}

function makeServices(): {
  userService: MemoryUserService<TestUser>;
  clientService: MemoryClientService<{ client: TestClient; user: TestUser }>;
  tokenService: UngatedTokenService;
} {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<{
    client: TestClient;
    user: TestUser;
  }>({
    userService,
  });
  const tokenService = new UngatedTokenService({ clientService, userService });
  return { userService, clientService, tokenService };
}

const addUser = (
  service: unknown,
  user: TestUser,
  password: string,
): Promise<void> =>
  (service as MemoryUserService<TestUser>).add(user, password);
const addClient = (
  service: unknown,
  client: TestClient,
  secret?: string,
  ownerUserId?: string,
): Promise<void> =>
  (service as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
    client,
    secret,
    ownerUserId,
  );

runTokenStoreContractTests<{ client: TestClient; user: TestUser }>({
  describeName: "a token service whose revokeCode ignores the client",
  makeServices,
  addUser,
  addClient,
});

runTokenStoreContractTests<{ client: TestClient; user: TestUser }>({
  describeName:
    "a token service whose revokeCode ignores the client, opted out",
  revokeCodeChecksClient: false,
  makeServices,
  addUser,
  addClient,
});
