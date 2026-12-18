import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { expect, it } from "vitest";
import { extractMarkdownSnippets } from "./doc-check.ts";

// Run each program with imports resolved as if saved alongside the page.
// The second README program sets up API middleware without logging anything.
it.each([
  { source: "README.md", outputs: ["200 Bearer", ""] },
  { source: "docs/guides/express.md", outputs: ["200 200"] },
  { source: "docs/guides/nestjs.md", outputs: ["404 200 200 200"] },
  { source: "docs/guides/fastify.md", outputs: ["401 403 200"] },
  {
    source: "docs/guides/use-udibo.md",
    heading: "Test server-side PKCE in TypeScript",
    outputs: ["S256 exchange complete"],
  },
  {
    source: "docs/guides/testing.md",
    heading: "Control time",
    outputs: ["Expired token rejected"],
  },
  { source: "examples/hono/app-with-own-auth/README.md", outputs: ["200 401"] },
  {
    source: "docs/guides/angular.md",
    outputs: ["Missing state refused, S256 exchange complete"],
  },
  {
    source: "docs/guides/vue.md",
    outputs: ["<span>Ada</span> <span>Sign in</span>"],
  },
  {
    source: "docs/guides/nextjs.md",
    outputs: ["200 false 302"],
  },
  {
    source: "docs/guides/react.md",
    heading: "Test the first server render",
    outputs: ["<span>Avery</span>\n<span>Sign in</span>"],
  },
  {
    source: "templates/react-router/README.md",
    heading: "Check a protected loader",
    outputs: ["302 /auth/login /dashboard?tab=billing"],
  },
])("runs the examples in $source", ({ source, heading, outputs }) => {
  const path = resolve(import.meta.dirname, "..", source);
  const markdown = readFileSync(path, "utf8");
  // Other sections of these guides require application configuration.
  const section = heading
    ? (markdown.split(`## ${heading}\n`)[1]?.split("\n## ")[0] ?? "")
    : markdown;
  const { snippets } = extractMarkdownSnippets(source, section);
  expect(snippets).toHaveLength(outputs.length);
  for (const [index, snippet] of snippets.entries()) {
    const result = spawnSync(
      process.execPath,
      ["--input-type=module-typescript"],
      {
        cwd: dirname(path),
        input: snippet.code,
        encoding: "utf8",
        timeout: 20_000,
      },
    );
    expect(result.error).toBeUndefined();
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout.trim()).toBe(outputs[index]);
  }
});
