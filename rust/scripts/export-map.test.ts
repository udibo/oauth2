import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import {
  buildRows,
  type ExportMap,
  fileEntry,
  main,
  render,
  rustName,
  snakeCase,
  unusedKeys,
} from "./export-map.ts";

describe("rustName", () => {
  it("snake-cases functions and keeps SCREAMING constants", () => {
    assert.equal(rustName("generateCodeVerifier", "function"), "generate_code_verifier");
    assert.equal(rustName("CODE_VERIFIER_MIN_LENGTH", "const"), "CODE_VERIFIER_MIN_LENGTH");
    assert.equal(rustName("base64urlEncode", "function"), "base64url_encode");
    assert.equal(snakeCase("toOAuth2Error"), "to_oauth2_error");
  });

  it("drops the Interface suffix from types, since Rust traits carry none", () => {
    assert.equal(rustName("TokenReaderInterface", "interface"), "TokenReader");
    assert.equal(rustName("Interface", "interface"), "Interface");
    assert.equal(rustName("BasicScope", "class"), "BasicScope");
  });

  it("strips a framework prefix from types and functions", () => {
    assert.equal(rustName("HonoBffOptions", "interface", "Hono"), "BffOptions");
    assert.equal(rustName("honoResourceServer", "function", "Hono"), "resource_server");
    assert.equal(rustName("Hono", "class", "Hono"), "Hono");
  });
});

const map: ExportMap = {
  files: {
    "utils/pkce.ts": { crate: "udibo-oauth2", module: "pkce" },
    "react/*": { skip: "browser code" },
    "server/grants/*": { crate: "udibo-oauth2", module: "authorization::grants", feature: "authorization" },
  },
  symbols: {
    "utils/pkce.ts#challengeMethods": { name: "ChallengeMethods::default", note: "Default impl" },
    "utils/pkce.ts#CODE_VERIFIER_PATTERN": { skip: "no regex" },
  },
};

const kinds = (s: { name: string }) =>
  (/^[a-z]/.test(s.name) ? "function" : s.name.includes("_") ? "const" : "class") as never;

describe("fileEntry", () => {
  it("prefers an exact key and falls back to the longest dir/* key", () => {
    assert.equal(fileEntry(map, "utils/pkce.ts")?.module, "pkce");
    assert.equal(fileEntry(map, "server/grants/password.ts")?.feature, "authorization");
    assert.equal(fileEntry(map, "react/provider.tsx")?.skip, "browser code");
    assert.equal(fileEntry(map, "server/other.ts"), undefined);
  });
});

describe("buildRows", () => {
  const specifier = "@udibo/oauth2/server/authorization";

  it("applies overrides, skips and the default naming", () => {
    const rows = buildRows(
      [
        { name: "generateState", file: "utils/pkce.ts", specifier },
        { name: "challengeMethods", file: "utils/pkce.ts", specifier },
        { name: "CODE_VERIFIER_PATTERN", file: "utils/pkce.ts", specifier },
        { name: "PasswordGrant", file: "server/grants/password.ts", specifier },
      ],
      map,
      kinds,
    );
    assert.deepEqual(
      rows.map((r) => [r.rust, r.feature, r.note]),
      [
        ["udibo_oauth2::pkce::generate_state", "", ""],
        ["udibo_oauth2::pkce::ChallengeMethods::default", "", "Default impl"],
        ["", "", "Not ported: no regex"],
        ["udibo_oauth2::authorization::grants::PasswordGrant", "authorization", ""],
      ],
    );
  });

  it("lets a symbol move to another module and feature", () => {
    const rows = buildRows(
      [{ name: "SigningAlgorithm", file: "server/grants/keys.ts", specifier }],
      {
        ...map,
        symbols: { "server/grants/keys.ts#SigningAlgorithm": { module: "models", feature: "" } },
      },
      kinds,
    );
    assert.deepEqual(
      rows.map((r) => [r.rust, r.feature]),
      [["udibo_oauth2::models::SigningAlgorithm", ""]],
    );
  });

  it("throws naming every unmapped file", () => {
    assert.throws(
      () =>
        buildRows(
          [
            { name: "a", file: "new/a.ts", specifier },
            { name: "b", file: "new/b.ts", specifier },
          ],
          map,
          kinds,
        ),
      /no entry for: new\/a\.ts, new\/b\.ts/,
    );
  });
});

describe("unusedKeys", () => {
  it("reports file and symbol entries no export uses", () => {
    assert.deepEqual(
      unusedKeys([{ name: "generateState", file: "utils/pkce.ts", specifier: "x" }], map),
      ["react/*", "server/grants/*", "utils/pkce.ts#challengeMethods", "utils/pkce.ts#CODE_VERIFIER_PATTERN"],
    );
  });
});

describe("render", () => {
  it("groups rows by entrypoint and escapes pipes", () => {
    const text = render([
      { specifier: "@udibo/oauth2/url", name: "safeReturnTo", rust: "udibo_oauth2::url::safe_return_to", crate: "udibo-oauth2", feature: "", note: "a | b" },
    ]);
    assert.match(text, /## `@udibo\/oauth2\/url`/);
    assert.match(text, /\| `safeReturnTo` \| `udibo_oauth2::url::safe_return_to` \|  \| a \\\| b \|/);
  });
});

describe("main", () => {
  it("passes --check on the committed map and fails it once EXPORTS.md drifts", (t) => {
    t.mock.method(console, "error", () => {});
    const repo = mkdtempSync(join(tmpdir(), "export-map-"));
    cpSync(join(import.meta.dirname, "..", "..", "typescript", "src"), join(repo, "typescript", "src"), { recursive: true });
    cpSync(join(import.meta.dirname, "..", "..", "typescript", "jsr.json"), join(repo, "typescript", "jsr.json"));
    cpSync(join(import.meta.dirname, "..", "porting"), join(repo, "rust", "porting"), { recursive: true });
    const rust = join(repo, "rust");
    assert.equal(main(rust, true), 1);
    assert.equal(main(rust, false), 0);
    assert.equal(main(rust, true), 0);
    writeFileSync(join(rust, "EXPORTS.md"), readFileSync(join(rust, "EXPORTS.md"), "utf8") + "drift\n");
    assert.equal(main(rust, true), 1);
  });
});
