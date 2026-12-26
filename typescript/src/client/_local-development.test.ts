import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { localDevelopmentUrl } from "./_local-development.ts";

const fixture = new URL(
  "../../../conformance/fixtures/local-development.json",
  import.meta.url,
);
const { cases } = JSON.parse(readFileSync(fixture, "utf8")) as {
  cases: { name: string; url: string; accepted: boolean; message?: string }[];
};

for (const c of cases) {
  it(`local development: ${c.name}`, () => {
    const parse = () => localDevelopmentUrl(c.url, "issuer");
    if (c.accepted) expect(parse().href).toBe(new URL(c.url).href);
    else if (c.message) expect(parse).toThrow(new TypeError(c.message));
    else expect(parse).toThrow(/localDevelopment requires issuer/);
  });
}
