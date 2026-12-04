import { describe, expect, it } from "vitest";
import { runSuiteInChild } from "./_test_child.ts";

describe("runDeviceAuthorizationServiceContractTests rejects faulty stores", () => {
  const cases: [fault: string, failing: string[], message: string][] = [
    [
      "device-revoke",
      [
        "a device store whose revoke reads then deletes revoke answers true to exactly one of 8 concurrent claims",
        "a device store whose revoke reads then deletes approve racing a claim never restores the claimed authorization",
      ],
      "every caller told it claimed the device code mints its own tokens",
    ],
    [
      "device-revoke-marks-record",
      [
        "a device store whose revoke marks the record it was handed revoke answers true to exactly one of 8 concurrent claims",
        "a device store whose revoke marks the record it was handed approve racing a claim never restores the claimed authorization",
      ],
      "every caller told it claimed the device code mints its own tokens",
    ],
    [
      "device-revoke-device-code-records",
      [
        "a device store whose revoke reads then deletes only for device-code records revoke answers true to exactly one of 8 concurrent claims",
        "a device store whose revoke reads then deletes only for device-code records approve racing a claim never restores the claimed authorization",
      ],
      "every caller holds the getByDeviceCode record: overlapping polls",
    ],
    [
      "device-approve-user-code-records",
      [
        "a device store whose approve reads then writes only for user-code records approve takes effect for exactly one of 8 concurrent approvals",
        "a device store whose approve reads then writes only for user-code records approve racing a claim never restores the claimed authorization",
      ],
      "every caller holds the getByUserCode record: approval must be one conditional write",
    ],
    [
      "device-approve",
      [
        "a device store whose approve reads then writes approve takes effect for exactly one of 8 concurrent approvals",
        "a device store whose approve reads then writes approve racing a claim never restores the claimed authorization",
      ],
      "approval must be one conditional write on a pending record",
    ],
    [
      "device-approve-marks-record",
      [
        "a device store whose approve marks the record it was handed approve takes effect for exactly one of 8 concurrent approvals",
        "a device store whose approve marks the record it was handed approve racing a claim never restores the claimed authorization",
      ],
      "approval must be one conditional write on a pending record",
    ],
    [
      "device-approve-restores-claimed",
      [
        "a device store whose approve restores a claimed record approve racing a claim never restores the claimed authorization",
      ],
      "an approval that overlaps the claim must not bring the device code back",
    ],
  ];

  for (const [fault, failing, message] of cases) {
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
      expect(
        run.tests.flatMap((test) => test.failureMessages).join("\n"),
      ).toContain(message);
    });
  }
});
