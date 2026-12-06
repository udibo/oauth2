/**
 * The `oidc keygen` command: the signing key an OIDC provider persists as
 * `OIDC_SIGNING_KEY`, ES256 unless `--alg RS256` asks otherwise.
 *
 * @module
 */

import {
  exportSigningKeyJwk,
  generateSigningKey,
  SIGNING_ALGORITHMS,
  type SigningAlgorithm,
} from "../server/signing-keys.ts";
import { shownArgument } from "./_arguments.ts";

const GUIDANCE = [
  "Store the JWK printed on stdout as the OIDC_SIGNING_KEY secret in your",
  "production secret store. It contains private key material: never commit it,",
  "never paste it into a log, and give every instance the same value so they",
  "all sign consistently.",
  "",
  "Leave OIDC_SIGNING_KEY unset in dev and test — the server falls back to an",
  "ephemeral per-process key there.",
].join("\n");

/** `oidc keygen --help`. */
export function keygenHelp(): string {
  return [
    `Usage: udibo-oauth2 oidc keygen [--alg <${SIGNING_ALGORITHMS.join("|")}>]`,
    "",
    "Prints a new private signing JWK as one line on stdout, for the",
    "OIDC_SIGNING_KEY secret, and guidance on stderr. Writes nothing to disk.",
    "",
    "Options:",
    "  --alg <alg>  The key's algorithm. Default: ES256.",
  ].join("\n");
}

function parseKeygenArgs(args: string[]): SigningAlgorithm {
  if (args.length === 0) return "ES256";
  const [flag, value, ...rest] =
    args.length === 1 && args[0].startsWith("--alg=")
      ? ["--alg", args[0].slice("--alg=".length)]
      : args;
  if (flag !== "--alg" || value === undefined || rest.length > 0) {
    throw new Error(
      `oidc keygen takes only --alg <${SIGNING_ALGORITHMS.join("|")}>, got: ${args.map(shownArgument).join(" ")}`,
    );
  }
  if (!SIGNING_ALGORITHMS.includes(value as SigningAlgorithm)) {
    throw new Error(
      `oidc keygen --alg must be one of ${SIGNING_ALGORITHMS.join(", ")}, got: ${shownArgument(value)}`,
    );
  }
  return value as SigningAlgorithm;
}

/**
 * Generates a fresh signing key, prints its private JWK as one line on
 * stdout, and prints operator guidance on stderr. Nothing is written to disk.
 *
 * Accepts `--alg ES256` (the default) or `--alg RS256`; throws on any other
 * argument.
 */
export async function oidcKeygen(args: string[]): Promise<void> {
  const alg = parseKeygenArgs(args);
  const key = await generateSigningKey({ alg });
  console.log(JSON.stringify(await exportSigningKeyJwk(key)));
  console.error(
    `Generated an ${alg} OIDC signing key (kid ${key.kid}).\n\n${GUIDANCE}`,
  );
}
