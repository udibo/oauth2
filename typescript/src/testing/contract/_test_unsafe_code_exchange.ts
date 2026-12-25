import type { TestClient, TestUser } from "../_test_fixtures.ts";
import { addClient, addUser } from "./_test_memory_services.ts";
import { lockingCodeExchangeServices } from "./_test_locking_code_exchange.ts";
import { runCodeExchangeContractTests } from "./code-exchange.ts";

runCodeExchangeContractTests<{ client: TestClient; user: TestUser }>({
  describeName:
    "a store that awaits between its claim and its insert, takes no code lock, and leaves the barrier unwired",
  makeServices: (barriers) =>
    lockingCodeExchangeServices(barriers, {
      awaitsBarrier: false,
      locksCodes: false,
    }),
  addUser,
  addClient,
});

runCodeExchangeContractTests<{ client: TestClient; user: TestUser }>({
  describeName:
    "a store whose claim is visible before its insert and that takes no code lock",
  makeServices: (barriers) =>
    lockingCodeExchangeServices(barriers, { locksCodes: false }),
  addUser,
  addClient,
});
