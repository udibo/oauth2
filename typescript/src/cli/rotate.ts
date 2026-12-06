/**
 * The `oidc rotate` command: replaces one algorithm's current signing key with
 * a new one and moves the old key to `previous`, so it stays published while
 * the tokens it signed expire.
 *
 * @module
 */

import type { Stats } from "node:fs";
import { lstat, open, readFile, rename, stat, unlink } from "node:fs/promises";
import { jwkThumbprint } from "../utils/_jwk-thumbprint.ts";
import { looksLikeJson, shownArgument } from "./_arguments.ts";
import {
  exportSigningKeyJwk,
  generateSigningKey,
  SIGNING_ALGORITHMS,
  type SigningAlgorithm,
} from "../server/signing-keys.ts";

const REMOVAL_MARGIN_SECONDS = 300;
const MAX_TOKEN_LIFETIME_SECONDS = 315_360_000;

interface RotateArgs {
  keys: string;
  out?: string;
  stdout: boolean;
  alg?: SigningAlgorithm;
  tokenLifetimeSeconds: number;
}

type Jwk = JsonWebKey & { kid?: string; alg?: string };

interface KeySet {
  current: Jwk[];
  previous: Jwk[];
}

/** `oidc rotate --help`. */
export function rotateHelp(): string {
  return [
    "Usage: udibo-oauth2 oidc rotate --keys <file> (--out <file> | --stdout)",
    "                           --token-lifetime <seconds> [--alg <alg>]",
    "",
    "Replaces one algorithm's current signing key with a new one and moves the",
    "old key to previous, so it stays published while the tokens it signed",
    "expire. Prints when the old key can be removed.",
    "",
    "Options:",
    "  --keys <file>               Key set file: one private JWK, a list of current",
    "                              keys (default first), or { current, previous }.",
    "  --out <file>                Write the new set here, atomically, private to",
    "                              this user (mode 600 on Unix). May be --keys.",
    "  --stdout                    Print the new set, private keys included.",
    "  --token-lifetime <seconds>  Longest lifetime of a token the old key signed.",
    `  --alg <${SIGNING_ALGORITHMS.join("|")}>`,
    "                              The key to rotate. Default: the default key's.",
  ].join("\n");
}

function parseRotateArgs(args: string[]): RotateArgs {
  const values = new Map<string, string>();
  let stdout = false;
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (arg === "--stdout") {
      stdout = true;
      continue;
    }
    const [flag, inline] = arg.includes("=")
      ? [arg.slice(0, arg.indexOf("=")), arg.slice(arg.indexOf("=") + 1)]
      : [arg, undefined];
    if (!["--keys", "--out", "--alg", "--token-lifetime"].includes(flag)) {
      throw new Error(`oidc rotate does not take ${shownArgument(arg)}`);
    }
    const value = inline ?? args[++index];
    if (
      value === undefined ||
      (inline === undefined && value.startsWith("--"))
    ) {
      throw new Error(`${flag} needs a value`);
    }
    values.set(flag, value);
  }
  const keys = values.get("--keys");
  if (keys === undefined) throw new Error("oidc rotate needs --keys <file>");
  if (looksLikeJson(keys)) {
    throw new Error(
      "--keys takes the path of a key set file, not the key itself",
    );
  }
  const lifetime = values.get("--token-lifetime");
  if (lifetime === undefined) {
    throw new Error("oidc rotate needs --token-lifetime <seconds>");
  }
  if (
    !/^[1-9][0-9]*$/.test(lifetime) ||
    Number(lifetime) > MAX_TOKEN_LIFETIME_SECONDS
  ) {
    throw new Error(
      `--token-lifetime must be a positive whole number of seconds up to ${MAX_TOKEN_LIFETIME_SECONDS} (10 years), got: ${shownArgument(lifetime)}`,
    );
  }
  const out = values.get("--out");
  if (out === undefined && !stdout) {
    throw new Error(
      "oidc rotate writes private keys: pass --out <file>, or --stdout to print them",
    );
  }
  const alg = values.get("--alg");
  if (
    alg !== undefined &&
    !SIGNING_ALGORITHMS.includes(alg as SigningAlgorithm)
  ) {
    throw new Error(
      `oidc rotate --alg must be one of ${SIGNING_ALGORITHMS.join(", ")}, got: ${shownArgument(alg)}`,
    );
  }
  return {
    keys,
    stdout,
    tokenLifetimeSeconds: Number(lifetime),
    ...(out === undefined ? {} : { out }),
    ...(alg === undefined ? {} : { alg: alg as SigningAlgorithm }),
  };
}

async function readKeySet(path: string): Promise<KeySet> {
  let value: unknown;
  try {
    value = JSON.parse(await readFile(path, "utf8"));
  } catch (error) {
    if (error instanceof SyntaxError) throw new Error(`${path} is not JSON`);
    throw new Error(`could not read the --keys file (${errorCode(error)})`);
  }
  const set = toKeySet(value, path);
  if (set.current.length === 0) {
    throw new Error(`${path} must list at least one current key`);
  }
  for (const [index, jwk] of set.current.entries()) {
    if (
      typeof jwk.d !== "string" &&
      typeof (jwk as { priv?: unknown }).priv !== "string"
    ) {
      throw new Error(
        `${path} must hold private signing keys: current[${index}] has no private key`,
      );
    }
  }
  return set;
}

function toKeySet(value: unknown, path: string): KeySet {
  if (Array.isArray(value))
    return { current: value.map((v) => jwkOf(v, path)), previous: [] };
  if (!isRecord(value))
    throw new Error(
      `${path} must hold a JWK, a list of JWKs, or { current, previous }`,
    );
  if (!("current" in value))
    return { current: [jwkOf(value, path)], previous: [] };
  const current = Array.isArray(value.current)
    ? value.current
    : [value.current];
  const previous = value.previous === undefined ? [] : value.previous;
  if (!Array.isArray(previous))
    throw new Error(`${path} previous must be a list of JWKs`);
  return {
    current: current.map((v) => jwkOf(v, path)),
    previous: previous.map((v) => jwkOf(v, path)),
  };
}

function jwkOf(value: unknown, path: string): Jwk {
  if (!isRecord(value)) throw new Error(`${path} must hold JWK objects`);
  return value as Jwk;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function algorithmOf(jwk: Jwk): string | undefined {
  if (typeof jwk.alg === "string") return jwk.alg;
  if (jwk.kty === "RSA") return "RS256";
  if (jwk.kty === "EC" && jwk.crv === "P-256") return "ES256";
  return undefined;
}

function algorithmsOf(path: string, current: Jwk[]): string[] {
  return current.map((jwk, index) => {
    const alg = algorithmOf(jwk);
    if (alg === undefined) {
      throw new Error(
        `${path} current[${index}] has no alg; add the key's "alg"`,
      );
    }
    return alg;
  });
}

function errorCode(error: unknown): string {
  return String((error as NodeJS.ErrnoException).code);
}

async function existing(path: string): Promise<Stats | undefined> {
  try {
    return await lstat(path);
  } catch {
    return undefined;
  }
}

function resetPermissions(before: Stats, after: Stats): string | undefined {
  if (process.platform === "win32") return undefined;
  const changed = [];
  if (before.uid !== after.uid) changed.push(`owner ${before.uid}`);
  if (before.gid !== after.gid) changed.push(`group ${before.gid}`);
  if ((before.mode & 0o7777) !== (after.mode & 0o7777)) {
    changed.push(`mode ${(before.mode & 0o7777).toString(8)}`);
  }
  return changed.length === 0 ? undefined : changed.join(", ");
}

async function writePrivately(
  path: string,
  contents: string,
): Promise<string | undefined> {
  const before = await existing(path);
  if (before?.isSymbolicLink()) {
    throw new Error("--out is a symlink; pass the path of the file itself");
  }
  if (before !== undefined && !before.isFile()) {
    throw new Error("--out must be a regular file or a new path");
  }
  const temporary = `${path}.${crypto.randomUUID()}.tmp`;
  let handle;
  try {
    handle = await open(temporary, "wx", 0o600);
  } catch (error) {
    throw new Error(`could not write the --out file (${errorCode(error)})`);
  }
  try {
    try {
      await handle.writeFile(contents);
    } finally {
      await handle.close();
    }
    await rename(temporary, path);
  } catch (error) {
    await unlink(temporary).catch(() => {});
    throw new Error(`could not write the --out file (${errorCode(error)})`);
  }
  if (before === undefined) return undefined;
  const after = await stat(path).catch(() => undefined);
  return after === undefined ? undefined : resetPermissions(before, after);
}

/**
 * Rotates one algorithm's signing key in a key set file: generates a new key,
 * puts it in the old key's place in `current`, and moves the old key to the
 * front of `previous`. Earlier `previous` keys are kept. Writes the set to
 * `--out` (mode 0600 on POSIX systems; on Windows the file gets its folder's
 * access list) or, with `--stdout`, prints it first; private keys are never
 * printed otherwise. A symlink or another non-regular file at `--out` is
 * refused. When the replaced file had another owner, group or mode, says so
 * on stderr, so the operator can restore what the service reading it needs.
 * Prints the earliest time the old key can be removed.
 *
 * `--keys` holds one private JWK (as `oidc keygen` prints it), a list of
 * current keys with the default first, or `{ "current": [...],
 * "previous": [...] }`. `--alg` picks the key to rotate (default: the default
 * key). `--token-lifetime` is the longest lifetime, in seconds, of a token the
 * old key signed.
 */
export async function oidcRotate(args: string[]): Promise<void> {
  const options = parseRotateArgs(args);
  const set = await readKeySet(options.keys);
  const algorithms = algorithmsOf(options.keys, set.current);
  const alg = options.alg ?? (algorithms[0] as SigningAlgorithm);
  const index = algorithms.indexOf(alg);
  if (index === -1) {
    throw new Error(`the key set has no current ${alg} key to rotate`);
  }
  const old = set.current[index];
  const oldKid = old.kid ?? (await jwkThumbprint(old));
  const replacement = await exportSigningKeyJwk(
    await generateSigningKey({ alg }),
  );
  const rotated: KeySet = {
    current: set.current.map((jwk, i) => (i === index ? replacement : jwk)),
    previous: [old, ...set.previous],
  };
  const contents = `${JSON.stringify(rotated, null, 2)}\n`;
  if (options.stdout) console.log(contents.trimEnd());
  const reset =
    options.out === undefined
      ? undefined
      : await writePrivately(options.out, contents);

  const removeAfter = new Date(
    Date.now() + (options.tokenLifetimeSeconds + REMOVAL_MARGIN_SECONDS) * 1000,
  );
  console.error(
    [
      `Rotated the ${alg} signing key: kid ${replacement.kid} now signs, kid ${oldKid} is previous.`,
      "",
      "Deploy the new key set to every instance. Keep the previous key published",
      `until every token it signed has expired: the token lifetime (${options.tokenLifetimeSeconds} s)`,
      `plus ${REMOVAL_MARGIN_SECONDS / 60} minutes for clock skew, counted from when the last instance`,
      "stops signing with it.",
      `Remove kid ${oldKid} from previous no earlier than ${removeAfter.toISOString()}`,
      "if you deploy now.",
    ].join("\n"),
  );
  if (reset !== undefined) {
    console.error(
      `\nThe rewritten key file is private to this user (mode 600); it had ${reset}. Restore what the service that reads it needs.`,
    );
  }
}
