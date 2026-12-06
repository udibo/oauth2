import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import {
  buildRows,
  declaredItems,
  type ExportMap,
  fileEntry,
  main,
  render,
  rustName,
  snakeCase,
  unresolvedRows,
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

describe("declaredItems", () => {
  it("reads types, functions, macros, enum variants and use aliases", () => {
    const items = declaredItems(
      "pub struct Scope;\npub(crate) fn parse() {}\nmacro_rules! run_suite { () => {} }\npub enum Code {\n    AccessDenied,\n    Server(u16),\n}\npub use inner::Thing as Alias;\n",
    );
    for (const name of ["Scope", "parse", "run_suite", "Code", "AccessDenied", "Server", "Alias"]) {
      assert.ok(items.has(name), name);
    }
    assert.ok(!items.has("Thing"));
  });
});

describe("unresolvedRows", () => {
  const row = (rust: string, planned = false) => ({
    specifier: "x",
    name: "TsName",
    rust,
    crate: "udibo-oauth2",
    feature: "",
    note: "",
    planned,
  });
  const items = () => new Set(["scope", "Scope", "Endpoint", "path"]);

  it("accepts a path whose type and method are declared", () => {
    assert.deepEqual(unresolvedRows([row("udibo_oauth2::scope::Scope"), row("udibo_oauth2::Endpoint::path")], items), []);
  });

  it("reports a path the crate does not declare, unless it is planned", () => {
    assert.deepEqual(unresolvedRows([row("udibo_oauth2::scope::Missing")], items), [
      "TsName → udibo_oauth2::scope::Missing is not declared in udibo-oauth2",
    ]);
    assert.deepEqual(unresolvedRows([row("udibo_oauth2::scope::Missing", true)], items), []);
  });

  it("reports a planned row whose item now exists", () => {
    assert.deepEqual(unresolvedRows([row("udibo_oauth2::scope::Scope", true)], items), [
      'TsName → udibo_oauth2::scope::Scope exists; drop its "planned" entry',
    ]);
  });
});

describe("render", () => {
  it("groups rows by entrypoint and escapes pipes", () => {
    const text = render([
      { specifier: "@udibo/oauth2/url", name: "safeReturnTo", rust: "udibo_oauth2::url::safe_return_to", crate: "udibo-oauth2", feature: "", note: "a | b", planned: false },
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
    cpSync(join(import.meta.dirname, "..", "crates"), join(repo, "rust", "crates"), {
      recursive: true,
      filter: (source) => !source.split(/[\\/]/).includes("target"),
    });
    const rust = join(repo, "rust");
    assert.equal(main(rust, true), 1);
    assert.equal(main(rust, false), 0);
    assert.equal(main(rust, true), 0);
    writeFileSync(join(rust, "EXPORTS.md"), readFileSync(join(rust, "EXPORTS.md"), "utf8") + "drift\n");
    assert.equal(main(rust, true), 1);
  });
});
