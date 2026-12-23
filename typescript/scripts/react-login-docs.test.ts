import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { transformWithOxc } from "vite";
import { expect, it } from "vitest";
import { extractMarkdownSnippets } from "./doc-check.ts";

const source = "docs/guides/react.md";
const root = resolve(import.meta.dirname, "..");
const section =
  readFileSync(resolve(root, source), "utf8")
    .split("## Run a React login example in JavaScript\n")[1]
    ?.split("\n## ")[0] ?? "";
const { snippets } = extractMarkdownSnippets(source, section);

// The docs compiler checks the TSX form. Parse the same component as plain
// JSX too, so a TypeScript annotation can't silently exclude JS readers.
it.each([
  [401, "button", "Sign in"],
  [200, "heading", "Hello, Alice"],
  [503, "link", "Try again"],
] as const)(
  "renders the React login example as JSX after a %i",
  async (status, role, name) => {
    expect(snippets.map(({ lang }) => lang)).toEqual(["js", "tsx"]);
    const { code } = await transformWithOxc(snippets[1].code, "account.jsx", {
      jsx: { runtime: "automatic" },
    });
    const result = spawnSync(process.execPath, ["--input-type=module"], {
      cwd: root,
      encoding: "utf8",
      timeout: 20_000,
      input: `
      import assert from "node:assert/strict";
      import { JSDOM } from "jsdom";
      import { findByRole } from "@testing-library/react";
      ${snippets[0].code}
      const app = new Hono();
      app.route("/", accountRoutes);
      const markup = await (await app.request("/account")).text();
      assert.equal((await app.request("/idp.json")).status, 404);

      const dom = new JSDOM(markup, {url: "https://app.example/account"});
      assert.equal(dom.window.document.querySelector("script")?.getAttribute("src"), "/account.js");
      globalThis.window = dom.window;
      globalThis.document = dom.window.document;
      let requested;
      globalThis.fetch = async (url) => {
        requested = new URL(url, window.location.href).pathname;
        return ${status} === 200
          ? Response.json({ isAuthenticated: true, user: { sub: "42", name: "Alice" } })
          : new Response(null, { status: ${status} });
      };
      ${code}
      await findByRole(document.body, ${JSON.stringify(role)}, {name: ${JSON.stringify(name)}});
      assert.equal(requested, "/auth/session");
      dom.window.close();
    `,
    });
    expect(result.error).toBeUndefined();
    expect(result.status, result.stderr).toBe(0);
  },
);
