import { exportJWK, generateKeyPair, SignJWT, type CryptoKey, type JWK } from "jose";

interface Signer {
  kid: string;
  privateKey: CryptoKey;
  publicJwk: JWK;
}

let keys: Promise<{ fake: Signer; other: Signer }> | undefined;

async function signer(kid: string): Promise<Signer> {
  const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
  return { kid, privateKey, publicJwk: { ...(await exportJWK(publicKey)), kid, alg: "ES256", use: "sig" } };
}

function load(): Promise<{ fake: Signer; other: Signer }> {
  keys ??= Promise.all([signer("fake-1"), signer("other-1")]).then(([fake, other]) => ({ fake, other }));
  return keys;
}

/** The JWKS the fake server publishes: the `fake` key only, never `other`. */
export async function fakeJwks(): Promise<{ keys: JWK[] }> {
  return { keys: [(await load()).fake.publicJwk] };
}

/**
 * What a `$signed` value in a scenario names: the claims, an optional header
 * patch, and the key (`fake`, published at the fake's `/jwks`, by default;
 * `other` is unpublished; `none` makes an unsecured `alg: none` token).
 */
export interface SignSpec {
  claims: Record<string, unknown>;
  header?: Record<string, unknown>;
  key?: "fake" | "other" | "none";
}

/** Signs `spec` as a compact JWS. */
export async function signToken(spec: SignSpec): Promise<string> {
  if (spec.key === "none") {
    const encode = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString("base64url");
    return `${encode({ alg: "none", typ: "JWT", ...spec.header })}.${encode(spec.claims)}.`;
  }
  const key = (await load())[spec.key ?? "fake"];
  return await new SignJWT(spec.claims)
    .setProtectedHeader({ alg: "ES256", typ: "JWT", kid: key.kid, ...spec.header })
    .sign(key.privateKey);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Replaces every `{ $signed: SignSpec }` inside `value` with the signed token. */
export async function signAll(value: unknown): Promise<unknown> {
  if (Array.isArray(value)) return await Promise.all(value.map(signAll));
  if (!isRecord(value)) return value;
  const keysOf = Object.keys(value);
  if (keysOf.length === 1 && keysOf[0] === "$signed") return await signToken(value.$signed as SignSpec);
  const entries = await Promise.all(
    Object.entries(value).map(async ([key, item]) => [key, await signAll(item)] as const),
  );
  return Object.fromEntries(entries);
}
