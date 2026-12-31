import assert from "node:assert/strict";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { checkGuide, checkLock, checkVersion, lesson, projects, read } from "./check.mjs";

const { versions } = JSON.parse(read(join(lesson, "cases.json")));

test("TypeScript identifies a stale lock declaration even when npm can still install", () => {
  const lock = read(join(lesson, "typescript/package-lock.json"));
  const stale = lock.replace(versions.typescript, "0.0.1");
  const line = stale.split("\n").findIndex((s) => s.includes("0.0.1")) + 1;
  assert.throws(() => checkLock(stale, versions.typescript), {
    message: `TypeScript package-lock.json:${line}: expected ${versions.typescript}, got 0.0.1`,
  });
});

for (const [slug, { name, source, files }] of Object.entries(projects)) {
  test(`${name} reports a stale version at the manifest line`, () => {
    const manifest = read(join(lesson, slug, files[0]));
    const expected = versions[slug];
    const stale = manifest.replace(expected, "0.0.1");
    const line = stale.split("\n").findIndex((s) => s.includes("0.0.1")) + 1;
    assert.ok(line > 0);
    assert.throws(() => checkVersion(slug, stale, expected), {
      message: `${name} ${files[0]}:${line}: expected ${expected}, got 0.0.1`,
    });
  });

  test(`${name} reports the changed permission's line and regenerates only the sample`, (t) => {
    const repo = mkdtempSync(join(tmpdir(), "check-permissions-"));
    t.after(() => rmSync(repo, { recursive: true, force: true }));
    const root = join(repo, "examples/check-permissions");
    const guides = join(slug, "docs/guides");
    mkdirSync(join(root, slug), { recursive: true });
    mkdirSync(join(repo, guides), { recursive: true });
    copyFileSync(join(lesson, slug, source), join(root, slug, source));
    const guide = join(repo, guides, "use-udibo.md");
    const original = read(join(lesson, "../..", guides, "use-udibo.md"));
    const changed = original.replace('"posts:delete"', '"posts:publish"');
    const line = changed.split("\n").findIndex((s) => s.includes('"posts:publish"')) + 1;
    assert.ok(line > 0);
    writeFileSync(guide, changed);
    assert.throws(() => checkGuide(slug, { root }), (error) => {
      assert.ok(error.message.startsWith(`${name} ${guide}:${line}:`), error.message);
      assert.match(error.message, /posts:publish/);
      return true;
    });
    checkGuide(slug, { root, write: true });
    assert.equal(read(guide), original);
  });
}
