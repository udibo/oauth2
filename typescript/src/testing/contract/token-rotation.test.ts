import { describe, expect, it } from "vitest";
import { runSuiteInChild } from "./_test_child.ts";
import type { TestClient, TestUser } from "../_test_fixtures.ts";
import { MemoryClientService, MemoryUserService } from "../services.ts";
import { LockingTokenService } from "./_test_locking_token_service.ts";
import { runTokenRotationContractTests } from "./token-rotation.ts";

runTokenRotationContractTests<{ client: TestClient; user: TestUser }>({
  describeName:
    "a store that awaits between its claim and its insert satisfies the rotation contract when held there",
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
    }>(barriers);
    return { userService, clientService, tokenService };
  },
  addUser: (svc, user, pw) =>
    (svc as MemoryUserService<TestUser>).add(user, pw),
  addClient: (svc, client) =>
    (svc as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
      client,
    ),
});

let serial = 0;
runTokenRotationContractTests<{ client: TestClient; user: TestUser }>({
  describeName:
    "a store with fam_<n> family ids satisfies the rotation contract with makeFamilyId",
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
    }>(barriers, { familyIdFormat: /^fam_[0-9]+$/ });
    return { userService, clientService, tokenService };
  },
  addUser: (svc, user, pw) =>
    (svc as MemoryUserService<TestUser>).add(user, pw),
  addClient: (svc, client) =>
    (svc as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
      client,
    ),
  makeFamilyId: () => `fam_${++serial}`,
});

describe("runTokenRotationContractTests revokeByUser", () => {
  it("fails a store whose revokeByUser does not wait for a rotation holding the user's family", async () => {
    const run = await runSuiteInChild(
      "src/testing/contract/_test_unlocked_revoke_by_user.ts",
    );
    const failed = run.tests.filter((test) => test.status === "failed");

    expect(
      run.exitCode,
      `the suite must fail this store:\n${run.output}`,
    ).not.toBe(0);
    expect(failed.map((test) => test.fullName)).toStrictEqual([
      "a store whose revokeByUser deletes the user's live tokens without taking their family locks leaves no live member when the user's tokens are revoked while a rotation is in flight",
    ]);
    expect(failed[0].failureMessages.join("\n")).toContain(
      "revokeByUser must revoke each of the user's families",
    );
  });
});

describe("runTokenRotationContractTests tombstone visibility", () => {
  it("fails a store whose rotate makes the claim visible before the rotated-out tombstone", async () => {
    const run = await runSuiteInChild(
      "src/testing/contract/_test_late_tombstone_rotation.ts",
    );
    const failed = run.tests.filter((test) => test.status === "failed");

    expect(
      run.exitCode,
      `the suite must fail this store:\n${run.output}`,
    ).not.toBe(0);
    expect(failed.map((test) => test.fullName)).toStrictEqual([
      "a store whose rotate claims the parent before its insert but writes the tombstone after it leaves no live member when the user's tokens are revoked while a rotation is in flight",
      "a store whose rotate claims the parent before its insert but writes the tombstone after it leaves no live member when the rotated-out token is revoked while its rotation is in flight",
    ]);
    expect(failed[1].failureMessages.join("\n")).toContain(
      "is visible to getRevokedRefreshToken",
    );
  });
});

describe("runTokenRotationContractTests with makeFamilyId", () => {
  it("fails a fam_<n> store whose rotate takes no family lock", async () => {
    const run = await runSuiteInChild(
      "src/testing/contract/_test_serial_family_rotation.ts",
    );
    const failed = run.tests.filter((test) => test.status === "failed");
    const unlocked = [
      "leaves no live member when the family is revoked while a rotation is in flight",
      "leaves no live member when the code that issued the family is replayed while a rotation is in flight",
      "leaves no live member when the user's tokens are revoked while a rotation is in flight",
      "leaves no live member when the rotated-out token is revoked while its rotation is in flight",
      "answers a replay that arrives while a rotation is held after its claim with invalid_grant, without revoking the family",
      "leaves the parent live and persists nothing when the successor cannot be persisted",
      "rolls the claim back when the insert fails after it",
    ];

    expect(
      run.exitCode,
      `the suite must fail this store:\n${run.output}`,
    ).not.toBe(0);
    expect(
      failed.map((test) =>
        unlocked.find((name) => test.fullName.endsWith(name)),
      ),
    ).toStrictEqual(unlocked);
    expect(failed[0].failureMessages.join("\n")).toContain(
      "revokeFamily must wait for a rotation holding the family",
    );
    expect(
      failed.flatMap((test) => test.failureMessages).join("\n"),
      "every failure must come from the store's behavior, not its family ids",
    ).not.toContain("invalid input syntax for family id");
  });
});

describe("runTokenRotationContractTests with default options", () => {
  it("fails every held case for a store whose rotate never reaches the barrier", async () => {
    const run = await runSuiteInChild(
      "src/testing/contract/_test_unwired_rotate_barrier.ts",
    );
    const failed = run.tests.filter((test) => test.status === "failed");
    const held = [
      "leaves no live member when the family is revoked while a rotation is in flight",
      "leaves no live member when the code that issued the family is replayed while a rotation is in flight",
      "leaves no live member when the user's tokens are revoked while a rotation is in flight",
      "leaves no live member when the rotated-out token is revoked while its rotation is in flight",
      "refuses a second rotation that starts while the first is held after its claim",
      "answers a replay that arrives while a rotation is held after its claim with invalid_grant, without revoking the family",
      "does not hold a rotation in another family behind a held one",
      "rolls the claim back when the insert fails after it",
    ];

    expect(
      run.exitCode,
      `the suite must fail this store:\n${run.output}`,
    ).not.toBe(0);
    expect(
      failed.map((test) => held.find((name) => test.fullName.endsWith(name))),
    ).toStrictEqual(held);
    for (const test of failed) {
      expect(test.failureMessages.join("\n")).toContain(
        "rotate settled without awaiting barriers.afterClaim",
      );
    }
    expect(
      run.tests.filter(
        (test) =>
          test.status === "skipped" &&
          !test.fullName.endsWith(
            "independent handles not run across independent handles — a refresh token's survival and single rotation across workers is not covered (no openHandle)",
          ),
      ),
      "a held case must fail, never skip, when the store is not opted out",
    ).toStrictEqual([]);
  });
});

describe("runTokenRotationContractTests catches a store whose racing call arrives late", () => {
  const cases: [fault: string, failing: string[]][] = [
    [
      "rotation-revoke-family",
      [
        "a store whose rotate takes no family lock and whose revokeFamily arrives late leaves no live member when the family is revoked while a rotation is in flight",
        "a store whose rotate takes no family lock and whose revokeFamily arrives late leaves no live member when the code that issued the family is replayed while a rotation is in flight",
        "a store whose rotate takes no family lock and whose revokeFamily arrives late leaves no live member when the user's tokens are revoked while a rotation is in flight",
        "a store whose rotate takes no family lock and whose revokeFamily arrives late leaves no live member when the rotated-out token is revoked while its rotation is in flight",
        "a store whose rotate takes no family lock and whose revokeFamily arrives late answers a replay that arrives while a rotation is held after its claim with invalid_grant, without revoking the family",
        "a store whose rotate takes no family lock and whose revokeFamily arrives late leaves the parent live and persists nothing when the successor cannot be persisted",
        "a store whose rotate takes no family lock and whose revokeFamily arrives late rolls the claim back when the insert fails after it",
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

describe("runTokenRotationContractTests with openHandle", () => {
  it("fails durable stores that lose a refresh token with its handle or rotate it on two handles", async () => {
    const run = await runSuiteInChild(
      "src/testing/contract/_test_handle_token_rotation.ts",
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
        "a durable token store that keeps refresh tokens in each handle independent handles rotates a refresh token saved through one handle after that handle closes",
        "a durable token store that keeps refresh tokens in each handle independent handles gives a refresh token exactly one successor across 8 independent handles rotating it at once",
        "a durable store whose rotate reads the parent, yields, then revokes it independent handles gives a refresh token exactly one successor across 8 independent handles rotating it at once",
      ].sort(),
    );
  });
});
