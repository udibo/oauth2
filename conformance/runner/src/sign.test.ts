import { describe, expect, it } from "vitest";

import { signAll } from "./sign.ts";

describe("signAll", () => {
  it("resolves a $repeat inside a $signed header before signing", async () => {
    const token = (await signAll({
      $signed: { header: { pad: { $repeat: ["x", 5] } }, claims: { sub: "user-1" } },
    })) as string;
    const header = JSON.parse(Buffer.from(token.split(".")[0]!, "base64url").toString()) as { pad: unknown };
    expect(header.pad).toBe("xxxxx");
  });
});
