import { describe, expect, it } from "vitest";
import { migrateTo1 } from "./migrate-to-1.0.mjs";

const run = (src: string): string => {
  const once = migrateTo1(src).text;
  expect(migrateTo1(once).text, "a second run changes nothing").toBe(once);
  return once;
};

describe("migrate-to-1.0", () => {
  it("swaps the Like interfaces and the shipped classes to the 1.0 names", () => {
    expect(
      run(
        'import { RateLimiter, type RateLimiterLike, MemoryRateLimitStore } from "@udibo/oauth2/identity";\n' +
          "const limiter: RateLimiterLike = new RateLimiter({ store: new MemoryRateLimitStore() });\n",
      ),
    ).toBe(
      'import { DefaultRateLimiter, type RateLimiter, MemoryRateLimitStore } from "@udibo/oauth2/identity";\n' +
        "const limiter: RateLimiter = new DefaultRateLimiter({ store: new MemoryRateLimitStore() });\n",
    );
  });

  it("renames a class used as a value without the Like interface beside it", () => {
    expect(
      run(
        'import { AccountLockout } from "@udibo/oauth2/identity";\n' +
          "export const lockout = new AccountLockout({ store });\n",
      ),
    ).toBe(
      'import { DefaultAccountLockout } from "@udibo/oauth2/identity";\n' +
        "export const lockout = new DefaultAccountLockout({ store });\n",
    );
  });

  it("renames PasswordHasherLike", () => {
    expect(
      run(
        'import type { PasswordHasherLike } from "@udibo/oauth2/identity";\n' +
          "let hasher: PasswordHasherLike;\n",
      ),
    ).toBe(
      'import type { PasswordHasher } from "@udibo/oauth2/identity";\n' +
        "let hasher: PasswordHasher;\n",
    );
  });

  it("leaves a type-only RateLimiter alone, since it reads the same on 1.0", () => {
    const src =
      'import type { RateLimiter } from "@udibo/oauth2/identity";\n' +
      "export let limiter: RateLimiter | undefined;\n";
    expect(run(src)).toBe(src);
  });

  it("leaves an application's own RateLimiter alone when the file does not import it", () => {
    const src =
      'import { MemoryRateLimitStore } from "@udibo/oauth2/identity";\n' +
      "class RateLimiter {}\n" +
      "new RateLimiter();\n";
    expect(run(src)).toBe(src);
  });
});
