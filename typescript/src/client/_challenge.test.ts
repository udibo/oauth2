import { describe, expect, it } from "vitest";
import { reportsChallengeError } from "./_challenge.ts";

describe("reportsChallengeError", () => {
  it.each([
    ['Bearer error="invalid_token"', "Bearer", true],
    ["Bearer error=invalid_token", "Bearer", true],
    ['bearer realm="api", ERROR = "invalid_token"', "Bearer", true],
    [
      'Basic realm="api", Bearer realm="api", error=invalid_token',
      "Bearer",
      true,
    ],
    ["Basic, Bearer error=invalid_token", "Bearer", true],
    ['Basic error="invalid_token", Bearer realm="api"', "Bearer", false],
    [
      'Bearer error_description="say \\"hi\\", error=invalid_token", error="insufficient_scope"',
      "Bearer",
      false,
    ],
    ['Bearer error_description="open, error=invalid_token', "Bearer", false],
    ['Bearer error="invalid_token"', "DPoP", false],
    [
      'Bearer realm="api", DPoP algs="ES256", error="use_dpop_nonce"',
      "DPoP",
      true,
    ],
    ['Bearer error="invalid_tokens"', "Bearer", false],
    ["", "Bearer", false],
    [null, "Bearer", false],
  ] as const)("%s for %s is %s", (header, scheme, expected) => {
    const code = header?.includes("use_dpop_nonce")
      ? "use_dpop_nonce"
      : "invalid_token";
    expect(reportsChallengeError(header, scheme, code)).toStrictEqual(expected);
  });
});
