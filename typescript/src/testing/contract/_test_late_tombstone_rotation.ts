import type { TestClient, TestUser } from "../_test_fixtures.ts";
import { addClient, addUser, memoryServices } from "./_test_memory_services.ts";
import { LockingTokenService } from "./_test_locking_token_service.ts";
import { runTokenRotationContractTests } from "./token-rotation.ts";

runTokenRotationContractTests<{ client: TestClient; user: TestUser }>({
  describeName:
    "a store whose rotate claims the parent before its insert but writes the tombstone after it",
  makeServices: (barriers) => {
    const { userService, clientService } = memoryServices();
    const tokenService = new LockingTokenService<{
      client: TestClient;
      user: TestUser;
    }>(barriers, { tombstoneAfterInsert: true });
    return { userService, clientService, tokenService };
  },
  addUser,
  addClient,
});
