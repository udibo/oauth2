/**
 * The `oidc keygen` command: the signing key an OIDC provider persists as
 * `OIDC_SIGNING_KEY`. ES256 by default; `--alg` picks another algorithm.
 *
 * @module
 */

import {
  exportSigningKeyJwk,
  generateSigningKey,
  SIGNING_ALGORITHMS,
  type SigningAlgorithm,
} from "../server/signing-keys.ts";

const GUIDANCE = [
  "Store the JWK printed on stdout as the OIDC_SIGNING_KEY secret in your",
  "production secret store. It contains private key material: never commit it,",
  "never paste it into a log, and give every instance the same value so they",
  "all sign consistently.",
  "",
  "Leave OIDC_SIGNING_KEY unset in dev and test — the server falls back to an",
  "ephemeral per-process key there.",
].join("\n");

function parseAlgorithm(args: string[]): SigningAlgorithm {
  let algorithm: string | undefined;
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    let value: string | undefined;
    if (arg === "--alg") {
      value = args[++index];
      if (value === undefined) {
        throw new Error("oidc keygen --alg needs a value");
      }
    } else if (arg.startsWith("--alg=")) {
      value = arg.slice("--alg=".length);
    } else {
      throw new Error(`oidc keygen does not take ${arg}`);
    }
    if (algorithm !== undefined)
      throw new Error("oidc keygen takes --alg once");
    algorithm = value;
  }
  algorithm ??= "ES256";
  if (!(SIGNING_ALGORITHMS as readonly string[]).includes(algorithm)) {
    throw new Error(
      `oidc keygen --alg must be one of ${SIGNING_ALGORITHMS.join(", ")}, got ${algorithm}`,
    );
  }
  return algorithm as SigningAlgorithm;
}

/**
 * Generates a fresh signing key, ES256 unless `--alg <name>` names another
 * algorithm, prints its private JWK as one line on stdout, and prints
 * operator guidance on stderr. Nothing is written to disk.
 *
 * Throws on any argument other than one `--alg`, or an algorithm outside
 * `SIGNING_ALGORITHMS`.
 */
export async function oidcKeygen(args: string[]): Promise<void> {
  const algorithm = parseAlgorithm(args);
  const key = await generateSigningKey(algorithm);
  console.log(JSON.stringify(await exportSigningKeyJwk(key)));
  console.error(
    `Generated an ${algorithm} OIDC signing key (kid ${key.kid}).\n\n${GUIDANCE}`,
  );
}
