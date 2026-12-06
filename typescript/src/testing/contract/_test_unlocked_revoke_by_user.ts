import type { TestClient, TestUser } from "../_test_fixtures.ts";
import { MemoryClientService, MemoryUserService } from "../services.ts";
import { LockingTokenService } from "./_test_locking_token_service.ts";
import { runTokenRotationContractTests } from "./token-rotation.ts";

runTokenRotationContractTests<{ client: TestClient; user: TestUser }>({
  describeName:
    "a store whose revokeByUser deletes the user's live tokens without taking their family locks",
  makeServices: (barriers) => {
    const userService = new MemoryUserService<TestUser>();
    const clientService = new MemoryClientService<{
      client: TestClient;
      user: TestUser;
    }>({
      userService,
    });
    const tokenService = new LockingTokenService<{
      client: TestClient;
      user: TestUser;
    }>(barriers, { revokeByUserLocksFamilies: false });
    return { userService, clientService, tokenService };
  },
  addUser: (svc, user, pw) =>
    (svc as MemoryUserService<TestUser>).add(user, pw),
  addClient: (svc, client) =>
    (svc as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
      client,
    ),
});
