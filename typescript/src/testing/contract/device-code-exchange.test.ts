import { describe, expect, it } from "vitest";
import type { TestClient, TestUser } from "../_test_fixtures.ts";
import {
  MemoryClientService,
  MemoryDeviceAuthorizationService,
  MemoryTokenStore,
  MemoryUserService,
} from "../services.ts";
import { runSuiteInChild } from "./_test_child.ts";
import { lockingDeviceCodeExchangeServices } from "./_test_locking_device_code_exchange.ts";
import { runDeviceCodeExchangeContractTests } from "./device-code-exchange.ts";

const addUser = (
  service: unknown,
  user: TestUser,
  password: string,
): Promise<void> =>
  (service as MemoryUserService<TestUser>).add(user, password);
const addClient = (service: unknown, client: TestClient): Promise<void> =>
  (service as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
    client,
  );

runDeviceCodeExchangeContractTests<{ client: TestClient; user: TestUser }>({
  describeName:
    "MemoryTokenStore paired with its device store satisfies the device code exchange contract",
  makeServices: () => {
    const userService = new MemoryUserService<TestUser>();
    const clientService = new MemoryClientService<{
      client: TestClient;
      user: TestUser;
    }>({
      userService,
    });
    const deviceAuthorizationService = new MemoryDeviceAuthorizationService<{
      client: TestClient;
      user: TestUser;
    }>({ clientService, userService });
    const tokenService = new MemoryTokenStore<{
      client: TestClient;
      user: TestUser;
    }>({
      clientService,
      userService,
      deviceAuthorizationService,
    });
    return {
      userService,
      clientService,
      deviceAuthorizationService,
      tokenService,
    };
  },
  addUser,
  addClient,
  exchangeAwaitsBarrier: false,
  openHandle: (services) => services,
});

runDeviceCodeExchangeContractTests<{ client: TestClient; user: TestUser }>({
  describeName:
    "a store that awaits between its claim and its insert satisfies the device code exchange contract when held there",
  makeServices: (barriers) => lockingDeviceCodeExchangeServices(barriers),
  addUser,
  addClient,
});

describe("runDeviceCodeExchangeContractTests against a save-then-revoke store", () => {
  it("fails the store whose losing exchanges each persist a token", async () => {
    const run = await runSuiteInChild(
      "src/testing/contract/_test_unsafe_device_code_exchange.ts",
    );
    const suite = "a store that saves the token and then revokes, with no lock";

    expect(
      run.exitCode,
      `the suite must fail this store:\n${run.output}`,
    ).not.toBe(0);
    expect(
      run.tests
        .filter(
          (test) => test.status === "failed" && test.fullName.startsWith(suite),
        )
        .map((test) => test.fullName.slice(suite.length + 1)),
    ).toStrictEqual([
      "persists exactly one token for 8 concurrent exchanges of one device code",
    ]);
  });
});

describe("runDeviceCodeExchangeContractTests catches a store whose racing call arrives late", () => {
  const cases: [fault: string, failing: string[]][] = [
    [
      "device-racing-exchange",
      [
        "a store without a device code lock whose exchange arrives late refuses a second exchange that starts while the first is held after its claim",
      ],
    ],
  ];

  for (const [fault, failing] of cases) {
    it(`fails ${fault} when the call reaches the store 99 ms into the 100 ms hold`, async () => {
      const run = await runSuiteInChild(
        "src/testing/contract/_test_late_racing_calls.ts",
        { LATE_FAULT: fault },
      );
      expect(
        run.exitCode,
        `the suite must fail this store:\n${run.output}`,
      ).not.toBe(0);
      expect(
        run.tests
          .filter((test) => test.status === "failed")
          .map((test) => test.fullName)
          .sort(),
      ).toStrictEqual([...failing].sort());
    });
  }
});

describe("runDeviceCodeExchangeContractTests with openHandle", () => {
  it("fails durable stores that lose an approval with its handle or hand it to two handles", async () => {
    const run = await runSuiteInChild(
      "src/testing/contract/_test_handle_device_code_exchange.ts",
    );
    const failed = run.tests
      .filter((test) => test.status === "failed")
      .map((test) => test.fullName)
      .sort();

    expect(
      run.exitCode,
      `the suite must fail these stores:\n${run.output}`,
    ).not.toBe(0);
    expect(failed).toStrictEqual(
      [
        "a durable device store that keeps approvals in each handle independent handles exchanges an authorization approved through one handle after that handle closes",
        "a durable device store that keeps approvals in each handle independent handles hands an authorization to exactly one of 8 independent handles exchanging it at once",
        "a durable store whose exchange reads the authorization, yields, then deletes it independent handles hands an authorization to exactly one of 8 independent handles exchanging it at once",
      ].sort(),
    );
  });
});
