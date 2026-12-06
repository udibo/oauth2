import { describe, expect, it } from "vitest";
import type { TestClient, TestUser } from "../_test_fixtures.ts";
import type { MemoryClientService, MemoryUserService } from "../services.ts";
import { runSuiteInChild } from "./_test_child.ts";
import { lockingCodeExchangeServices } from "./_test_locking_code_exchange.ts";
import { runCodeExchangeContractTests } from "./code-exchange.ts";

runCodeExchangeContractTests<{ client: TestClient; user: TestUser }>({
  describeName:
    "a store that awaits between its claim and its insert satisfies the code exchange contract when held there",
  makeServices: (barriers) => lockingCodeExchangeServices(barriers),
  addUser: (svc, user, pw) =>
    (svc as MemoryUserService<TestUser>).add(user, pw),
  addClient: (svc, client) =>
    (svc as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
      client,
    ),
});

describe("runCodeExchangeContractTests revokeCode verifier check", () => {
  it("fails a store that drops the verifier by default, and registers an ignored case when it opts out", async () => {
    const run = await runSuiteInChild(
      "src/testing/contract/_test_unbound_code_exchange.ts",
    );
    const unbound = "a paired store that drops the verifier ";
    const optedOut = "a paired store that drops the verifier, opted out ";
    const inSuite = (suite: string, status: string): string[] =>
      run.tests
        .filter(
          (test) => test.status === status && test.fullName.startsWith(suite),
        )
        .map((test) => test.fullName.slice(suite.length).trim())
        .toSorted();

    expect(
      run.exitCode,
      `the suite must fail this store:\n${run.output}`,
    ).not.toBe(0);
    expect(inSuite(unbound, "failed")).toStrictEqual([
      "keeps the token's codeVerifierHash, so revokeCode refuses another verifier and revokes for its own",
    ]);
    expect(inSuite(optedOut, "failed")).toStrictEqual([]);
    expect(inSuite(optedOut, "skipped")).toContain(
      "revokeCode ignores the presented verifier — a replay that names a public client, with any verifier, revokes the token exchangeCode saved (revokeCodeChecksVerifier: false)",
    );
  });
});

describe("runCodeExchangeContractTests with default options", () => {
  it("fails the stores that leave a replay a gap to land in", async () => {
    const run = await runSuiteInChild(
      "src/testing/contract/_test_unsafe_code_exchange.ts",
    );
    const failed = (suite: string) =>
      run.tests
        .filter(
          (test) => test.status === "failed" && test.fullName.startsWith(suite),
        )
        .map((test) => test.fullName.slice(suite.length + 1));
    const unwired =
      "a store that awaits between its claim and its insert, takes no code lock, and leaves the barrier unwired";
    const unlocked =
      "a store whose claim is visible before its insert and that takes no code lock";

    expect(
      run.exitCode,
      `the suite must fail these stores:\n${run.output}`,
    ).not.toBe(0);
    expect(failed(unwired).toSorted()).toStrictEqual(
      [
        "does not hold an exchange of another code behind a held one",
        "leaves no live token when the code is replayed through the grant while its exchange is in flight",
        "refuses a second exchange that starts while the first is held after its claim",
        "rolls the claim back when the insert fails after it",
      ].toSorted(),
    );
    for (const test of run.tests.filter(
      (test) => test.status === "failed" && test.fullName.startsWith(unwired),
    )) {
      expect(test.failureMessages.join("\n")).toContain(
        "exchangeCode settled without awaiting barriers.afterClaim",
      );
    }
    expect(failed(unlocked).toSorted()).toStrictEqual(
      [
        "leaves no live token when the code is replayed through the grant while its exchange is in flight",
        "rolls the claim back when the insert fails after it",
      ].toSorted(),
    );
    expect(
      run.tests.filter(
        (test) =>
          test.status === "skipped" &&
          !test.fullName.endsWith(
            "independent handles not run across independent handles — a code's survival and single redemption across workers is not covered (no openHandle)",
          ),
      ),
      "a held case must fail, never skip, when the store is not opted out",
    ).toStrictEqual([]);
  });
});

describe("runCodeExchangeContractTests catches a store whose racing call arrives late", () => {
  const cases: [fault: string, failing: string[]][] = [
    [
      "code-replay",
      [
        "a store without a code lock whose replay reaches revokeCode late leaves no live token when the code is replayed through the grant while its exchange is in flight",
        "a store without a code lock whose replay reaches revokeCode late rolls the claim back when the insert fails after it",
      ],
    ],
    [
      "code-racing-exchange",
      [
        "a store without a code lock that claims at commit and whose exchange arrives late leaves no live token when the code is replayed through the grant while its exchange is in flight",
        "a store without a code lock that claims at commit and whose exchange arrives late refuses a second exchange that starts while the first is held after its claim",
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

describe("runCodeExchangeContractTests with openHandle", () => {
  it("fails durable stores that lose a code with its handle or hand it to two handles", async () => {
    const run = await runSuiteInChild(
      "src/testing/contract/_test_handle_code_exchange.ts",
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
        "a durable code store that keeps codes in each handle independent handles exchanges a code saved through one handle after that handle closes",
        "a durable code store that keeps codes in each handle independent handles hands a code to exactly one of 8 independent handles exchanging it at once",
        "a durable store whose exchange reads the code, yields, then deletes it independent handles hands a code to exactly one of 8 independent handles exchanging it at once",
      ].sort(),
    );
  });
});
