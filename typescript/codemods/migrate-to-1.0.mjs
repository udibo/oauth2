#!/usr/bin/env node
// Migrates an application from @udibo/oauth2 0.104 or later to 1.0. Upgrade
// the package, then run it on your source:
//
//     node node_modules/@udibo/oauth2/codemods/migrate-to-1.0.mjs [--dry-run] <file-or-directory>...
//
// It renames the exports listed in RENAMES_1_0 where a file imports them from
// "@udibo/oauth2", keeping your local name with `as` where the new name is
// already taken, and running it twice changes nothing more. It leaves names
// the file does not import alone. Changes the type checker reports instead
// are listed in docs/upgrade-to-1.0.md.
import {
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { extname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { migrate } from "./migrate-to-standard.mjs";

export const RENAMES_1_0 = {
  RateLimiterLike: "RateLimiter",
  RateLimiter: "DefaultRateLimiter",
  AccountLockoutLike: "AccountLockout",
  AccountLockout: "DefaultAccountLockout",
  PasswordHasherLike: "PasswordHasher",
};

/** Rewrites one file's source for 1.0; returns { text, notes }. */
export function migrateTo1(src) {
  return migrate(src, {
    renames: renamesFor(src),
    removed: {},
    renameUnimported: false,
  });
}

// `RateLimiter` and `AccountLockout` name the class before 1.0 and the
// interface after it. Rename the class only where the file shows the old
// meaning: the `...Like` interface beside it, or the name used as a value.
// A type-only use reads the same either way, because the class implements
// the interface.
function renamesFor(src) {
  const renames = { ...RENAMES_1_0 };
  for (const name of ["RateLimiter", "AccountLockout"]) {
    const old =
      new RegExp(`\\b${name}Like\\b`).test(src) ||
      new RegExp(`\\b(new|extends|instanceof)\\s+${name}\\b`).test(src);
    if (!old) delete renames[name];
  }
  return renames;
}

const SOURCE = new Set([
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
]);
const SKIP_DIRS = new Set([
  "node_modules",
  "dist",
  ".git",
  "build",
  "coverage",
]);

function* walk(path) {
  const stat = statSync(path);
  if (stat.isDirectory()) {
    for (const entry of readdirSync(path)) {
      if (SKIP_DIRS.has(entry)) continue;
      yield* walk(join(path, entry));
    }
  } else if (SOURCE.has(extname(path)) && !path.endsWith(".d.ts")) {
    yield path;
  }
}

function main(argv) {
  const dryRun = argv.includes("--dry-run");
  const paths = argv.filter((arg) => !arg.startsWith("--"));
  if (paths.length === 0) {
    console.error(
      "usage: migrate-to-1.0.mjs [--dry-run] <file-or-directory>...",
    );
    return 2;
  }
  let changed = 0;
  for (const root of paths) {
    for (const file of walk(root)) {
      const src = readFileSync(file, "utf8");
      if (!src.includes("@udibo/oauth2")) continue;
      const { text, notes } = migrateTo1(src);
      for (const note of notes) console.log(`${file}: ${note}`);
      if (text === src) continue;
      changed++;
      if (!dryRun) writeFileSync(file, text);
      console.log(`${dryRun ? "would rewrite" : "rewrote"} ${file}`);
    }
  }
  console.log(`${changed} file(s) ${dryRun ? "to rewrite" : "rewritten"}`);
  return 0;
}

if (
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href
) {
  process.exitCode = main(process.argv.slice(2));
}
