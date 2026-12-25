import type { TestClient, TestUser } from "../_test_fixtures.ts";
import { MemoryClientService, MemoryUserService } from "../services.ts";

export function memoryServices(): {
  userService: MemoryUserService<TestUser>;
  clientService: MemoryClientService<{ client: TestClient; user: TestUser }>;
} {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<{
    client: TestClient;
    user: TestUser;
  }>({ userService });
  return { userService, clientService };
}

export const addUser = (
  svc: unknown,
  user: TestUser,
  password: string,
): Promise<void> => (svc as MemoryUserService<TestUser>).add(user, password);

export const addClient = (
  svc: unknown,
  client: TestClient,
  secret?: string,
  ownerUserId?: string,
): Promise<void> =>
  (svc as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
    client,
    secret,
    ownerUserId,
  );
