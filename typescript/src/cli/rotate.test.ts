import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  exportSigningKeyJwk,
  generateSigningKey,
  importSigningKeyJwk,
  RotatingSigningKeyProvider,
  type SigningAlgorithm,
} from "../server/signing-keys.ts";
import { runCli } from "./mod.ts";

type Jwk = JsonWebKey & { kid: string; alg: string };

let directory: string;

beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), "oidc-rotate-"));
});

afterEach(async () => {
  vi.useRealTimers();
  await rm(directory, { recursive: true, force: true });
});

async function privateJwk(alg?: SigningAlgorithm): Promise<Jwk> {
  return (await exportSigningKeyJwk(
    await generateSigningKey(alg ? { alg } : {}),
  )) as Jwk;
}

async function writeKeys(value: unknown): Promise<string> {
  const path = join(directory, "keys.json");
  await writeFile(path, JSON.stringify(value));
  return path;
}

async function readKeySet(
  path: string,
): Promise<{ current: Jwk[]; previous: Jwk[] }> {
  return JSON.parse(await readFile(path, "utf8"));
}

async function rotate(args: string[]): Promise<{
  code: number;
  stdout: string;
  stderr: string;
}> {
  using log = vi.spyOn(console, "log").mockImplementation(() => {});
  using error = vi.spyOn(console, "error").mockImplementation(() => {});
  const code = await runCli(["oidc", "rotate", ...args]);
  return {
    code,
    stdout: log.mock.calls.map((call) => String(call[0])).join("\n"),
    stderr: error.mock.calls.map((call) => String(call[0])).join("\n"),
  };
}

describe("oidc rotate", () => {
  it("promotes a new key and moves the old one to previous, printing no private key material", async () => {
    vi.useFakeTimers({
      now: Date.parse("2026-12-04T05:00:00Z"),
      toFake: ["Date"],
    });
    const old = await privateJwk();
    const keys = await writeKeys(old);
    const out = join(directory, "rotated.json");

    const result = await rotate([
      "--keys",
      keys,
      "--out",
      out,
      "--token-lifetime",
      "3600",
    ]);

    expect(result.code).toBe(0);
    expect(result.stdout).toBe("");
    expect(result.stderr).not.toContain(String(old.d));
    const rotated = await readKeySet(out);
    expect(rotated.current).toHaveLength(1);
    expect(rotated.current[0].alg).toBe("ES256");
    expect(rotated.current[0].kid).not.toBe(old.kid);
    expect(rotated.current[0].d).toEqual(expect.any(String));
    expect(rotated.previous).toStrictEqual([old]);
    expect(result.stderr).toContain(
      `Rotated the ES256 signing key: kid ${rotated.current[0].kid} now signs, kid ${old.kid} is previous.`,
    );
    expect(result.stderr).toContain(
      `Remove kid ${old.kid} from previous no earlier than 2026-12-04T06:05:00.000Z`,
    );
    expect(result.stderr).not.toContain(String(rotated.current[0].d));
    if (process.platform !== "win32") {
      expect((await stat(out)).mode & 0o777).toBe(0o600);
    }
  });

  it("writes a key set RotatingSigningKeyProvider loads, signing with the new key and publishing both", async () => {
    const old = await privateJwk();
    const keys = await writeKeys(old);
    await chmod(keys, 0o644);

    expect(
      (await rotate(["--keys", keys, "--out", keys, "--token-lifetime", "60"]))
        .code,
    ).toBe(0);
    if (process.platform !== "win32") {
      expect((await stat(keys)).mode & 0o777).toBe(0o600);
    }
    const rotated = await readKeySet(keys);
    const provider = new RotatingSigningKeyProvider({
      current: await Promise.all(rotated.current.map(importSigningKeyJwk)),
      previous: await Promise.all(rotated.previous.map(importSigningKeyJwk)),
    });

    expect((await provider.getSigningKey()).kid).toBe(rotated.current[0].kid);
    expect(
      (await provider.getPublicJwks()).keys.map(
        (key) => (key as { kid?: string }).kid,
      ),
    ).toStrictEqual([rotated.current[0].kid, old.kid]);
  });

  it("rotates only the --alg key, keeping the others and their order, and keeps earlier previous keys", async () => {
    const es256 = await privateJwk();
    const rs256 = await privateJwk("RS256");
    const retired = await privateJwk();
    const keys = await writeKeys({
      current: [es256, rs256],
      previous: [retired],
    });
    const out = join(directory, "rotated.json");

    const result = await rotate([
      "--keys",
      keys,
      "--out",
      out,
      "--alg",
      "RS256",
      "--token-lifetime",
      "600",
    ]);

    expect(result.code).toBe(0);
    const rotated = await readKeySet(out);
    expect(rotated.current[0]).toStrictEqual(es256);
    expect(rotated.current[1].alg).toBe("RS256");
    expect(rotated.current[1].kid).not.toBe(rs256.kid);
    expect(rotated.previous).toStrictEqual([rs256, retired]);
  });

  it("accepts a list of current keys and rotates the default key without --alg", async () => {
    const es256 = await privateJwk();
    const rs256 = await privateJwk("RS256");
    const keys = await writeKeys([rs256, es256]);
    const out = join(directory, "rotated.json");

    expect(
      (await rotate(["--keys", keys, "--out", out, "--token-lifetime", "60"]))
        .code,
    ).toBe(0);
    const rotated = await readKeySet(out);
    expect(rotated.current[0].alg).toBe("RS256");
    expect(rotated.current[0].kid).not.toBe(rs256.kid);
    expect(rotated.current[1]).toStrictEqual(es256);
    expect(rotated.previous).toStrictEqual([rs256]);
  });

  it("prints the rotated key set on stdout only when asked with --stdout", async () => {
    const old = await privateJwk();
    const keys = await writeKeys(old);

    const result = await rotate([
      "--keys",
      keys,
      "--stdout",
      "--token-lifetime",
      "60",
    ]);

    expect(result.code).toBe(0);
    const printed = JSON.parse(result.stdout);
    expect(printed.previous).toStrictEqual([old]);
    expect(printed.current[0].kid).not.toBe(old.kid);
    expect(JSON.parse(await readFile(keys, "utf8"))).toStrictEqual(old);
  });

  it("refuses malformed input and arguments without writing anything", async () => {
    const jwk = await privateJwk();
    const good = await writeKeys(jwk);
    const out = join(directory, "rotated.json");
    const notJson = join(directory, "not.json");
    await writeFile(notJson, "{");
    const publicOnly = join(directory, "public.json");
    const { d: _d, ...publicJwk } = jwk;
    await writeFile(publicOnly, JSON.stringify(publicJwk));
    const emptyCurrent = join(directory, "empty.json");
    await writeFile(emptyCurrent, JSON.stringify({ current: [] }));
    const notASet = join(directory, "string.json");
    await writeFile(notASet, JSON.stringify("not a key"));
    const badPrevious = join(directory, "bad-previous.json");
    await writeFile(
      badPrevious,
      JSON.stringify({ current: [jwk], previous: jwk }),
    );
    const notAJwk = join(directory, "not-a-jwk.json");
    await writeFile(notAJwk, JSON.stringify([jwk, 42]));
    const missing = join(directory, "missing.json");
    const base = ["--out", out, "--token-lifetime", "60"];

    const cases: [string[], string][] = [
      [
        ["--out", out, "--token-lifetime", "60"],
        "oidc rotate needs --keys <file>",
      ],
      [
        ["--keys", good, "--out", out],
        "oidc rotate needs --token-lifetime <seconds>",
      ],
      [
        ["--keys", good, "--out", out, "--token-lifetime", "soon"],
        "--token-lifetime must be a positive whole number of seconds up to 315360000 (10 years), got: soon",
      ],
      [
        ["--keys", good, "--token-lifetime", "60"],
        "oidc rotate writes private keys: pass --out <file>, or --stdout to print them",
      ],
      [
        ["--keys", good, ...base, "--alg", "HS256"],
        "oidc rotate --alg must be one of ES256, RS256, ML-DSA-44, ML-DSA-65, ML-DSA-87, got: HS256",
      ],
      [
        ["--keys", good, ...base, "--alg", "RS256"],
        "the key set has no current RS256 key to rotate",
      ],
      [
        ["--keys", good, ...base, "--force"],
        "oidc rotate does not take --force",
      ],
      [["--keys", notJson, ...base], `${notJson} is not JSON`],
      [
        ["--keys", publicOnly, ...base],
        `${publicOnly} must hold private signing keys: current[0] has no private key`,
      ],
      [
        ["--keys", emptyCurrent, ...base],
        `${emptyCurrent} must list at least one current key`,
      ],
      [
        ["--keys", notASet, ...base],
        `${notASet} must hold a JWK, a list of JWKs, or { current, previous }`,
      ],
      [
        ["--keys", badPrevious, ...base],
        `${badPrevious} previous must be a list of JWKs`,
      ],
      [["--keys", notAJwk, ...base], `${notAJwk} must hold JWK objects`],
      [["--keys", missing, ...base], "could not read the --keys file (ENOENT)"],
      [
        [
          "--keys",
          good,
          "--out",
          join(directory, "no-such-dir", "out.json"),
          "--token-lifetime",
          "60",
        ],
        "could not write the --out file (ENOENT)",
      ],
      [["--keys", good, ...base, "--alg"], "--alg needs a value"],
      [
        ["--keys", good, "--out", "--stdout", "--token-lifetime", "60"],
        "--out needs a value",
      ],
      [
        ["--keys", good, "--out", out, "--token-lifetime", "315360001"],
        "--token-lifetime must be a positive whole number of seconds up to 315360000 (10 years), got: 315360001",
      ],
      [
        ["--keys", JSON.stringify(jwk), "--stdout", "--token-lifetime", "60"],
        "--keys takes the path of a key set file, not the key itself",
      ],
      [
        [JSON.stringify(jwk), "--stdout", "--token-lifetime", "60"],
        "oidc rotate does not take (not shown)",
      ],
      [
        ["--keys", good, ...base, "--alg", JSON.stringify(jwk)],
        "oidc rotate --alg must be one of ES256, RS256, ML-DSA-44, ML-DSA-65, ML-DSA-87, got: (not shown)",
      ],
      [
        ["--keys", good, "--out", out, "--token-lifetime", JSON.stringify(jwk)],
        "--token-lifetime must be a positive whole number of seconds up to 315360000 (10 years), got: (not shown)",
      ],
    ];
    for (const [args, message] of cases) {
      const result = await rotate(args);
      expect(result.code, args.join(" ")).toBe(1);
      expect(result.stderr).toBe(`error: ${message}`);
    }
    await expect(stat(out)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("takes --flag=value, a single current key object, and keys without alg", async () => {
    const { alg: _rsAlg, ...rs256 } = await privateJwk("RS256");
    const { alg: _esAlg, ...es256 } = await privateJwk();
    const single = await writeKeys({ current: rs256 });
    const out = join(directory, "rotated.json");

    expect(
      (
        await rotate([
          `--keys=${single}`,
          `--out=${out}`,
          "--token-lifetime=60",
        ])
      ).code,
    ).toBe(0);
    const fromSingle = await readKeySet(out);
    expect(fromSingle.current).toHaveLength(1);
    expect(fromSingle.current[0].alg).toBe("RS256");
    expect(fromSingle.previous).toStrictEqual([rs256]);

    const both = await writeKeys([rs256, es256]);
    const result = await rotate([
      "--keys",
      both,
      "--stdout",
      "--alg",
      "ES256",
      "--token-lifetime",
      "60",
    ]);
    expect(result.code).toBe(0);
    const printed = JSON.parse(result.stdout);
    expect(printed.current[0]).toStrictEqual(rs256);
    expect(printed.current[1].alg).toBe("ES256");
    expect(printed.previous).toStrictEqual([es256]);
  });

  it("refuses an --out that is not a regular file, leaving nothing behind", async () => {
    const jwk = await privateJwk();
    const keys = await writeKeys(jwk);
    const out = join(directory, "a-directory");
    await mkdir(out);

    const result = await rotate([
      "--keys",
      keys,
      "--out",
      out,
      "--token-lifetime",
      "60",
    ]);

    expect(result.code).toBe(1);
    expect(result.stderr).toBe(
      "error: --out must be a regular file or a new path",
    );
    expect((await readdir(directory)).sort()).toStrictEqual([
      "a-directory",
      "keys.json",
    ]);
  });

  it("refuses a current key with no alg that is neither RSA nor P-256", async () => {
    const { alg: _alg, ...p384 } = {
      ...(await privateJwk()),
      crv: "P-384",
    };
    const keys = await writeKeys({ current: [await privateJwk(), p384] });

    const result = await rotate([
      "--keys",
      keys,
      "--stdout",
      "--token-lifetime",
      "60",
    ]);

    expect(result.code).toBe(1);
    expect(result.stdout).toBe("");
    expect(result.stderr).toBe(
      `error: ${keys} current[1] has no alg; add the key's "alg"`,
    );
  });

  it("prints the key set with --stdout and writes the same set to --out", async () => {
    const keys = await writeKeys(await privateJwk());
    const out = join(directory, "rotated.json");

    const result = await rotate([
      "--keys",
      keys,
      "--out",
      out,
      "--stdout",
      "--token-lifetime",
      "60",
    ]);

    expect(result.code).toBe(0);
    expect(JSON.parse(result.stdout)).toStrictEqual(await readKeySet(out));
  });

  it.skipIf(process.platform === "win32")(
    "says which owner, group or mode the rewritten --out lost",
    async () => {
      const keys = await writeKeys(await privateJwk());
      await chmod(keys, 0o640);

      const result = await rotate([
        "--keys",
        keys,
        "--out",
        keys,
        "--token-lifetime",
        "60",
      ]);

      expect(result.code).toBe(0);
      expect((await stat(keys)).mode & 0o777).toBe(0o600);
      expect(result.stderr).toContain(
        "\nThe rewritten key file is private to this user (mode 600); it had mode 640. Restore what the service that reads it needs.",
      );
    },
  );

  it.skipIf(process.platform === "win32")(
    "says nothing about permissions when the rewritten --out was already private",
    async () => {
      const keys = await writeKeys(await privateJwk());
      await chmod(keys, 0o600);

      const result = await rotate([
        "--keys",
        keys,
        "--out",
        keys,
        "--token-lifetime",
        "60",
      ]);

      expect(result.code).toBe(0);
      expect(result.stderr).not.toContain("rewritten key file");
    },
  );

  it("names a key without kid by the thumbprint the provider publishes it under", async () => {
    const { kid: _kid, ...old } = await privateJwk();
    const keys = await writeKeys(old);

    const result = await rotate([
      "--keys",
      keys,
      "--stdout",
      "--token-lifetime",
      "60",
    ]);

    expect(result.code).toBe(0);
    const { kid } = await importSigningKeyJwk(old);
    expect(result.stderr).toContain(`kid ${kid} is previous.`);
    expect(result.stderr).toContain(`Remove kid ${kid} from previous`);
  });

  it.skipIf(process.platform === "win32")(
    "refuses a symlinked --out instead of writing where it points",
    async () => {
      const old = await privateJwk();
      const keys = await writeKeys(old);
      const elsewhere = join(directory, "elsewhere.txt");
      await writeFile(elsewhere, "keep me");
      const link = join(directory, "out.json");
      await symlink(elsewhere, link);

      const result = await rotate([
        "--keys",
        keys,
        "--out",
        link,
        "--token-lifetime",
        "60",
      ]);

      expect(result.code).toBe(1);
      expect(result.stderr).toBe(
        "error: --out is a symlink; pass the path of the file itself",
      );
      expect(await readFile(elsewhere, "utf8")).toBe("keep me");
      expect((await lstat(link)).isSymbolicLink()).toBe(true);
    },
  );
});
