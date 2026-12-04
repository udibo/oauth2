import type * as FsPromises from "node:fs/promises";
import { mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import {
  exportSigningKeyJwk,
  generateSigningKey,
} from "../server/signing-keys.ts";

const failWrites = vi.hoisted(() => ({ enabled: false }));

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof FsPromises>();
  return {
    ...actual,
    open: async (...args: Parameters<typeof actual.open>) => {
      const handle = await actual.open(...args);
      if (!failWrites.enabled) return handle;
      return new Proxy(handle, {
        get(target, property, receiver) {
          if (property === "writeFile") {
            return () =>
              Promise.reject(
                Object.assign(new Error("no space left on device"), {
                  code: "ENOSPC",
                }),
              );
          }
          const value = Reflect.get(target, property, receiver);
          return typeof value === "function" ? value.bind(target) : value;
        },
      });
    },
  };
});

const { runCli } = await import("./mod.ts");

let directory: string;

beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), "oidc-rotate-fail-"));
});

afterEach(async () => {
  failWrites.enabled = false;
  await rm(directory, { recursive: true, force: true });
});

it("removes the temporary key file when writing it fails after it is created", async () => {
  const keys = join(directory, "keys.json");
  await writeFile(
    keys,
    JSON.stringify(await exportSigningKeyJwk(await generateSigningKey())),
  );
  failWrites.enabled = true;
  using _log = vi.spyOn(console, "log").mockImplementation(() => {});
  using error = vi.spyOn(console, "error").mockImplementation(() => {});

  const code = await runCli([
    "oidc",
    "rotate",
    "--keys",
    keys,
    "--out",
    join(directory, "rotated.json"),
    "--token-lifetime",
    "60",
  ]);

  expect(code).toBe(1);
  expect(String(error.mock.calls[0]?.[0])).toBe(
    "error: could not write the --out file (ENOSPC)",
  );
  expect(await readdir(directory)).toStrictEqual(["keys.json"]);
});
