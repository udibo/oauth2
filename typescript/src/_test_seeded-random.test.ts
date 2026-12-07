import { describe, expect, it } from "vitest";
import { SeededRandom } from "./_test_seeded-random.ts";
import { librarySourceMatches } from "./_test_sources.ts";
import { generateRecoveryCodes } from "./identity/mfa/recovery-codes.ts";
import { generateTotpSecret } from "./identity/mfa/totp.ts";

async function draw(
  seed: number,
): Promise<{ uuid: string; codes: string[]; secret: string }> {
  using _random = new SeededRandom(seed);
  return {
    uuid: crypto.randomUUID(),
    codes: (await generateRecoveryCodes({ count: 3 })).codes.map((code) =>
      code.expose(),
    ),
    secret: generateTotpSecret().base32.expose(),
  };
}

describe("SeededRandom", () => {
  it("repeats library randomness for the same seed", async () => {
    expect(await draw(42)).toStrictEqual(await draw(42));
  });

  it("draws different values for different seeds", async () => {
    expect(await draw(42)).not.toStrictEqual(await draw(43));
  });

  it("returns the real source once disposed", async () => {
    await draw(42);
    expect(crypto.randomUUID()).not.toBe(crypto.randomUUID());
    expect(crypto.randomUUID()).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
  });

  it("covers every library random draw, which comes only from Web Crypto", async () => {
    expect(
      await librarySourceMatches(/\bMath\.random\(/, (path) =>
        path.startsWith("react/"),
      ),
    ).toStrictEqual([]);
  });
});
