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
import { matching, next } from "./_lex.mjs";
import { migrate, runCli } from "./migrate-to-standard.mjs";

export const RENAMES_1_0 = {
  ExpressRequestLike: "ExpressRequest",
  ExpressResponseLike: "ExpressResponse",
  RateLimiterLike: "RateLimiter",
  RateLimiter: "DefaultRateLimiter",
  AccountLockoutLike: "AccountLockout",
  AccountLockout: "DefaultAccountLockout",
  PasswordHasherLike: "PasswordHasher",
};

const SWAPPED = ["RateLimiter", "AccountLockout"];

/** Rewrites one file's source for 1.0; returns { text, notes }. */
export function migrateTo1(src) {
  return migrate(src, {
    renames: renamesFor,
    removed: {},
    renameUnimported: false,
    namesOnly: true,
  });
}

// `RateLimiter` and `AccountLockout` name the class before 1.0 and the
// interface after it. Rename the class only where the file shows the old
// meaning: the `...Like` interface beside it, or a value import used as a
// class (`new`, `instanceof`, a class heritage clause). A type-only use reads
// the same either way, because the class implements the interface.
function renamesFor(imports, tokens, notes) {
  const renames = { ...RENAMES_1_0 };
  const imported = new Set();
  const values = new Map();
  for (const declaration of imports) {
    for (const spec of declaration.specifiers) {
      imported.add(spec.imported);
      if (!declaration.typeOnly && !spec.type) {
        values.set(spec.local, spec.imported);
      }
    }
  }
  const classes = new Set();
  for (let i = 0; i < tokens.length; i++) {
    const word = tokens[i].text;
    if (word !== "new" && word !== "instanceof" && word !== "class") continue;
    let j = next(tokens, i);
    if (word === "class") {
      if (tokens[j]?.type === "id" && tokens[j].text !== "extends")
        j = next(tokens, j);
      if (tokens[j]?.text === "<") {
        const close = matching(tokens, j);
        if (close === -1) continue;
        j = next(tokens, close);
      }
      if (tokens[j]?.text !== "extends") continue;
      j = next(tokens, j);
    }
    classes.add(values.get(tokens[j]?.text));
  }
  for (const name of SWAPPED) {
    if (imported.has(`${name}Like`) || classes.has(name)) continue;
    delete renames[name];
    if ([...values.values()].includes(name)) {
      notes.push(
        `${name} left as is: on 1.0 it names the interface; if this file uses the class, rename it to Default${name}`,
      );
    }
  }
  return renames;
}

runCli(import.meta.url, migrateTo1);
