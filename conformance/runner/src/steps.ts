import { createHash, randomBytes } from "node:crypto";

/**
 * A step a scenario names with `call:` for something YAML cannot say. It gets
 * the step's interpolated `with:` mapping and returns variables to add.
 * Steps use only Node built-ins and the shared fixtures, never an
 * implementation's code.
 */
export type CustomStep = (args: Record<string, unknown>) => Promise<Record<string, unknown>>;

function prefixed(args: Record<string, unknown>, fallback: string): string {
  return typeof args.as === "string" ? args.as : fallback;
}

/** The registry of `call:` steps, by name. */
export const STEPS: Record<string, CustomStep> = {
  /** A PKCE pair (RFC 7636): `<as>_verifier` and its S256 `<as>_challenge`. Default prefix `pkce`. */
  async pkce(args) {
    const name = prefixed(args, "pkce");
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    return { [`${name}_verifier`]: verifier, [`${name}_challenge`]: challenge };
  },
  /** An unguessable value for `state` or `nonce`, as `<as>` (default `random`). */
  async random(args) {
    return { [prefixed(args, "random")]: randomBytes(16).toString("base64url") };
  },
};
