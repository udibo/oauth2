import { describe, expect, it } from "vitest";
import { runSuiteInChild } from "./_test_child.ts";

describe("runAuthorizationCodeServiceContractTests rejects faulty stores", () => {
  const cases: [fault: string, failing: string[]][] = [
    [
      "code-revoke",
      [
        "a code store whose revoke reads then deletes revoke claims a saved code for exactly one of 8 concurrent callers",
      ],
    ],
    [
      "code-revoke-marks-record",
      [
        "a code store whose revoke marks the record it was handed revoke claims a saved code for exactly one of 8 concurrent callers",
      ],
    ],
    [
      "code-revoke-answers-saved",
      [
        "a code store whose revoke answers whether the code was saved revoke answers false for a code it already revoked",
        "a code store whose revoke answers whether the code was saved revoke claims a saved code for exactly one of 8 concurrent callers",
      ],
    ],
  ];

  for (const [fault, failing] of cases) {
    it(fault, async () => {
      const run = await runSuiteInChild(
        "src/testing/contract/_test_read_then_delete_claims.ts",
        { CLAIM_FAULT: fault },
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
