import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

const read = (path: string): string =>
  readFileSync(new URL(path, import.meta.url), "utf8");

describe("files published with the package", () => {
  for (const file of ["LICENSE", "SECURITY.md"]) {
    it(`keeps ${file} identical to the repository root's copy`, () => {
      expect(read(`../${file}`)).toBe(read(`../../${file}`));
    });
  }
});
