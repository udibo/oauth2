import { describe, expect, it } from "vitest";
import { jwkThumbprint } from "./_jwk-thumbprint.ts";

describe("jwkThumbprint", () => {
  it("hashes an EC key's crv, kty, x and y in lexicographic order", async () => {
    expect(
      await jwkThumbprint({
        y: "izbPvtQ_Nce_nKR9TBVR3mwsXonGCL8HG8qiGa4SYGM",
        x: "lW_EzJXSl3ZeT1-06WE7iBU3Vlm9ZKzsofnuaIQZ6qU",
        kty: "EC",
        crv: "P-256",
      }),
    ).toBe("hG0RV2LvokByO5hVjjpjEYhRsf303brZjUenGeiUJC4");
  });

  it("rejects a key missing a required member", async () => {
    await expect(
      jwkThumbprint({ kty: "EC", crv: "P-256", x: "AA" }),
    ).rejects.toThrow(/"y"/);
  });
});
