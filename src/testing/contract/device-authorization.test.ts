import { describe, expect, it } from "vitest";
import { runSuiteInChild } from "./_test_child.ts";

describe("runDeviceAuthorizationServiceContractTests rejects faulty stores", () => {
  const cases: [fault: string, failing: string[]][] = [
    [
      "device-revoke",
      [
        "a device store whose revoke reads then deletes revoke answers true to exactly one of 8 concurrent claims",
      ],
    ],
    [
      "device-revoke-marks-record",
      [
        "a device store whose revoke marks the record it was handed revoke answers true to exactly one of 8 concurrent claims",
      ],
    ],
    [
      "device-approve",
      [
        "a device store whose approve reads then writes approve takes effect for exactly one of 8 concurrent approvals",
      ],
    ],
    [
      "device-approve-marks-record",
      [
        "a device store whose approve marks the record it was handed approve takes effect for exactly one of 8 concurrent approvals",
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
