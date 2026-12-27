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

  it("ignores an old interface name in a comment on the second run", () => {
    const source =
      'import type { RateLimiterLike } from "@udibo/oauth2/identity";\n' +
      "// The application provides its own RateLimiterLike.\n" +
      "let limiter: RateLimiterLike;\n";
    expect(run(source)).toBe(
      'import type { RateLimiter } from "@udibo/oauth2/identity";\n' +
        "// The application provides its own RateLimiterLike.\n" +
        "let limiter: RateLimiter;\n",
    );
  });

  it("only treats imported names and real class uses as evidence", () => {
    const source =
      'import { AccountLockout } from "@udibo/oauth2/identity";\n' +
      'import type { AccountLockoutLike } from "./local";\n' +
      'const example = "new AccountLockout()";\n' +
      "type Options = AccountLockout | AccountLockoutLike;\n";
    expect(run(source)).toBe(source);
  });

  it("recognizes an aliased constructor across comments", () => {
    expect(
      run(
        'import { RateLimiter as Limit } from "@udibo/oauth2/identity";\n' +
          "const limiter = new /* default */ Limit({ store });\n",
      ),
    ).toBe(
      'import { DefaultRateLimiter as Limit } from "@udibo/oauth2/identity";\n' +
        "const limiter = new /* default */ Limit({ store });\n",
    );
  });

  it("keeps separate type and value aliases for the same class", () => {
    expect(
      run(
        'import type { RateLimiter as T } from "@udibo/oauth2/identity";\n' +
          'import { RateLimiter as L } from "@udibo/oauth2/identity";\n' +
          "const x: T = new L(params);\n",
      ),
    ).toBe(
      'import type { DefaultRateLimiter as T } from "@udibo/oauth2/identity";\n' +
        'import { DefaultRateLimiter as L } from "@udibo/oauth2/identity";\n' +
        "const x: T = new L(params);\n",
    );
  });

  it("keeps both local names when the default class name is taken", () => {
    const body =
      "const DefaultRateLimiter = 0;\n" +
      "const x: RateLimiterLike = new RateLimiter(params);\n";
    expect(
      run(
        'import { RateLimiter, type RateLimiterLike } from "@udibo/oauth2/identity";\n' +
          body,
      ),
    ).toBe(
      'import { DefaultRateLimiter as RateLimiter, type RateLimiter as RateLimiterLike } from "@udibo/oauth2/identity";\n' +
        body,
    );
  });

  it("skips pre-0.104 generics and scope operations alongside a rename", () => {
    const current =
      'import type { Token } from "@udibo/oauth2/server";\n' +
      "type T = Token<MyApp>;\n";
    expect(run(current)).toBe(current);
    const mixed =
      current +
      'import { BasicScope } from "@udibo/oauth2/server";\n' +
      'import type { PasswordHasherLike } from "@udibo/oauth2/identity";\n' +
      "BasicScope.union(a, b);\n" +
      's.has(new BasicScope("read"));\n';
    expect(run(mixed)).toBe(
      mixed.replace("PasswordHasherLike", "PasswordHasher"),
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

  it("keeps an interface that extends the Like interface on the 1.0 interface", () => {
    expect(
      run(
        'import { RateLimiter, type RateLimiterLike } from "@udibo/oauth2/identity";\n' +
          "interface Mine extends RateLimiterLike {}\n" +
          "const limiter = new RateLimiter({ store });\n",
      ),
    ).toBe(
      'import { DefaultRateLimiter, type RateLimiter } from "@udibo/oauth2/identity";\n' +
        "interface Mine extends RateLimiter {}\n" +
        "const limiter = new DefaultRateLimiter({ store });\n",
    );
  });

  it("keeps a generic bound on the 1.0 interface", () => {
    expect(
      run(
        'import type { RateLimiterLike } from "@udibo/oauth2/identity";\n' +
          "function wrap<T extends RateLimiterLike>(limiter: T): T { return limiter; }\n",
      ),
    ).toBe(
      'import type { RateLimiter } from "@udibo/oauth2/identity";\n' +
        "function wrap<T extends RateLimiter>(limiter: T): T { return limiter; }\n",
    );
  });

  it("leaves a generic bound on an already 1.0 RateLimiter alone", () => {
    const src =
      'import type { RateLimiter } from "@udibo/oauth2/identity";\n' +
      "function wrap<T extends RateLimiter>(limiter: T): T { return limiter; }\n";
    expect(run(src)).toBe(src);
  });

  it("renames a class that extends the shipped class", () => {
    expect(
      run(
        'import { AccountLockout } from "@udibo/oauth2/identity";\n' +
          "class Mine<T> extends AccountLockout {}\n",
      ),
    ).toBe(
      'import { DefaultAccountLockout } from "@udibo/oauth2/identity";\n' +
        "class Mine<T> extends DefaultAccountLockout {}\n",
    );
  });

  it("notes a value import of RateLimiter it leaves alone", () => {
    const src =
      'import { RateLimiter } from "@udibo/oauth2/identity";\n' +
      "export let limiter: RateLimiter | undefined;\n";
    const { text, notes } = migrateTo1(src);
    expect(text).toBe(src);
    expect(notes).toEqual([
      "RateLimiter left as is: on 1.0 it names the interface; if this file uses the class, rename it to DefaultRateLimiter",
    ]);
  });
});

it("keeps aliases for the Express BFF types", () => {
  expect(
    run(
      'import type { ExpressRequestLike as Req, ExpressResponseLike } from "@udibo/oauth2/express/bff";\nlet pair: [Req, ExpressResponseLike];',
    ),
  ).toBe(
    'import type { ExpressRequest as Req, ExpressResponse } from "@udibo/oauth2/express/bff";\nlet pair: [Req, ExpressResponse];',
  );
});
