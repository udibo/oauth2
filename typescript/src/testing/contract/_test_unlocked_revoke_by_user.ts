import type { TestClient, TestUser } from "../_test_fixtures.ts";
import { addClient, addUser, memoryServices } from "./_test_memory_services.ts";
import { LockingTokenService } from "./_test_locking_token_service.ts";
import { runTokenRotationContractTests } from "./token-rotation.ts";

runTokenRotationContractTests<{ client: TestClient; user: TestUser }>({
  describeName:
    "a store whose revokeByUser deletes the user's live tokens without taking their family locks",
  makeServices: (barriers) => {
    const { userService, clientService } = memoryServices();
    const tokenService = new LockingTokenService<{
      client: TestClient;
      user: TestUser;
    }>(barriers, { revokeByUserLocksFamilies: false });
    return { userService, clientService, tokenService };
  },
  addUser,
  addClient,
});
