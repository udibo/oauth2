import type { TestClient, TestUser } from "../_test_fixtures.ts";
import { MemoryTokenStore } from "../services.ts";
import { addClient, addUser, memoryServices } from "./_test_memory_services.ts";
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
  userService: ReturnType<typeof memoryServices>["userService"];
  clientService: ReturnType<typeof memoryServices>["clientService"];
  tokenService: UngatedTokenService;
} {
  const { userService, clientService } = memoryServices();
  const tokenService = new UngatedTokenService({ clientService, userService });
  return { userService, clientService, tokenService };
}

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
