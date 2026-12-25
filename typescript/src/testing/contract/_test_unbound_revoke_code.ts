import type { TestClient, TestUser } from "../_test_fixtures.ts";
import { MemoryTokenStore } from "../services.ts";
import { addClient, addUser, memoryServices } from "./_test_memory_services.ts";
import { runTokenStoreContractTests } from "./token.ts";

class UnboundTokenService extends MemoryTokenStore<{
  client: TestClient;
  user: TestUser;
}> {
  override revokeCode(code: string, client?: TestClient): Promise<boolean> {
    return super.revokeCode(code, client);
  }
}

function makeServices(): {
  userService: ReturnType<typeof memoryServices>["userService"];
  clientService: ReturnType<typeof memoryServices>["clientService"];
  tokenService: UnboundTokenService;
} {
  const { userService, clientService } = memoryServices();
  const tokenService = new UnboundTokenService({ clientService, userService });
  return { userService, clientService, tokenService };
}

runTokenStoreContractTests<{ client: TestClient; user: TestUser }>({
  describeName: "a token service whose revokeCode ignores the verifier",
  makeServices,
  addUser,
  addClient,
});

runTokenStoreContractTests<{ client: TestClient; user: TestUser }>({
  describeName:
    "a token service whose revokeCode ignores the verifier, opted out",
  revokeCodeChecksVerifier: false,
  makeServices,
  addUser,
  addClient,
});
