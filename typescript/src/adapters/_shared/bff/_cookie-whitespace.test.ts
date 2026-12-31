import type { Context } from "hono";
import { describe, expect, it } from "vitest";
import { cookieValue } from "../../express/_bff-http.ts";
import { readCookie } from "../../hono/bff/_cookie.ts";

function readWithHono(header: string, name: string): string | undefined {
  const headers = new Headers({ cookie: header });
  return readCookie({ req: { raw: { headers } } } as unknown as Context, name);
}

describe.each([
  ["Express", cookieValue],
  ["Hono", readWithHono],
])("%s cookie whitespace", (_adapter, read) => {
  it("trims spaces and tabs around names and values", () => {
    expect(read("other=1; \t sid \t= \tone two\t ; last=1", "sid")).toBe(
      "one two",
    );
    expect(read("sid= \t ", "sid")).toBe("");
  });

  it("keeps other whitespace, which makes a value malformed", () => {
    for (const character of ["\u00a0", "\v", "\f"]) {
      expect(read(`sid=${character}first; sid=second`, "sid")).toBe("second");
      expect(read(`sid=first${character}; sid=second`, "sid")).toBe("second");
    }
  });

  it("parses large cookie headers quickly", () => {
    const text = `${"start".padEnd(100_000)}end`;
    const header = `${text}=1; other=${text}; sid=${text}`;
    const started = performance.now();
    expect(read(header, "sid")).toBe(text);
    expect(performance.now() - started).toBeLessThan(1_000);
  });
});
