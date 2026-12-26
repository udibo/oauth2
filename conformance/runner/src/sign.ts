import { exportJWK, generateKeyPair, type CryptoKey, type JWK } from "jose";

import { createHmac, createPrivateKey, generateKeyPairSync, KeyObject, sign as nodeSign } from "node:crypto";

interface Signer {
  kid: string;
  alg: string;
  privateKey: CryptoKey | ReturnType<typeof createPrivateKey>;
  publicJwk: JWK;
}

/**
 * The keys a scenario can name. `fake` is the only key the fake publishes at
 * `/jwks` by default; the others appear only in a `{ $jwks: [...] }` set.
 * `other` is a second ES256 key, `rsa` a 2048-bit RS256 key, `rsa-1024` an
 * RS256 key below the 2048-bit minimum, `enc` an ES256 key published with
 * `use: enc`, and `es384-labelled` an ES256 key published with `alg: ES384`.
 */
export type KeyName = "fake" | "other" | "rsa" | "rsa-1024" | "enc" | "es384-labelled";

let keys: Promise<Record<KeyName, Signer>> | undefined;

async function ecSigner(kid: string, published: Partial<JWK>): Promise<Signer> {
  const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
  return { kid, alg: "ES256", privateKey, publicJwk: { ...(await exportJWK(publicKey)), kid, alg: "ES256", use: "sig", ...published } };
}

function rsaSigner(kid: string, modulusLength: number): Signer {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength });
  return { kid, alg: "RS256", privateKey, publicJwk: { ...publicKey.export({ format: "jwk" }), kid, alg: "RS256", use: "sig" } as JWK };
}

function load(): Promise<Record<KeyName, Signer>> {
  keys ??= Promise.all([
    ecSigner("fake-1", {}),
    ecSigner("other-1", {}),
    ecSigner("enc-1", { use: "enc" }),
    ecSigner("es384-labelled-1", { alg: "ES384" }),
  ]).then(([fake, other, enc, labelled]) => ({
    fake,
    other,
    enc,
    "es384-labelled": labelled,
    rsa: rsaSigner("rsa-1", 2048),
    "rsa-1024": rsaSigner("rsa-1024-1", 1024),
  }));
  return keys;
}

/** The JWKS the fake server publishes: the `fake` key only. */
export async function fakeJwks(): Promise<{ keys: JWK[] }> {
  return { keys: [(await load()).fake.publicJwk] };
}

/**
 * What a `$signed` value in a scenario names: the claims, an optional header
 * patch, and the key (a {@link KeyName}, `fake` by default; `none` makes an
 * unsecured `alg: none` token; `hs256-rsa` is HS256 keyed with the `rsa` key's
 * public JWK `n` bytes, the RSA-as-HMAC confusion).
 */
export interface SignSpec {
  claims: Record<string, unknown>;
  header?: Record<string, unknown>;
  omitKid?: boolean;
  key?: KeyName | "none" | "hs256-rsa";
}

const encode = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString("base64url");

/** Signs `spec` as a compact JWS. */
export async function signToken(spec: SignSpec): Promise<string> {
  if (spec.key === "none") {
    return `${encode({ alg: "none", typ: "JWT", ...spec.header })}.${encode(spec.claims)}.`;
  }
  const all = await load();
  if (spec.key === "hs256-rsa") {
    const rsa = all.rsa;
    const input = `${encode({ alg: "HS256", typ: "JWT", kid: rsa.kid, ...spec.header })}.${encode(spec.claims)}`;
    const mac = createHmac("sha256", Buffer.from(rsa.publicJwk.n!, "base64url")).update(input).digest("base64url");
    return `${input}.${mac}`;
  }
  const key = all[spec.key ?? "fake"];
  if (key.alg === "RS256") {
    const input = `${encode({ alg: "RS256", typ: "JWT", kid: spec.omitKid ? undefined : key.kid, ...spec.header })}.${encode(spec.claims)}`;
    const signature = nodeSign("sha256", Buffer.from(input), key.privateKey as ReturnType<typeof createPrivateKey>);
    return `${input}.${signature.toString("base64url")}`;
  }
  const input = `${encode({ alg: "ES256", typ: "JWT", kid: spec.omitKid ? undefined : key.kid, ...spec.header })}.${encode(spec.claims)}`;
  const signature = nodeSign("sha256", Buffer.from(input), {
    key: KeyObject.from(key.privateKey as CryptoKey),
    dsaEncoding: "ieee-p1363",
  });
  return `${input}.${signature.toString("base64url")}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Replaces every `{ $signed: SignSpec }` inside `value` with the signed token
 * (resolving the placeholders inside the spec first),
 * every `{ $jwks: [KeyName...] }` with a JWKS of those public keys (with
 * `$pad: N`, plus a `pad` member of N bytes), and every
 * `{ $repeat: [text, N] }` with `text` repeated N times.
 */
export async function signAll(value: unknown): Promise<unknown> {
  if (Array.isArray(value)) return await Promise.all(value.map(signAll));
  if (!isRecord(value)) return value;
  const keysOf = Object.keys(value);
  if (keysOf.length === 1 && keysOf[0] === "$signed") return await signToken((await signAll(value.$signed)) as SignSpec);
  if (keysOf.includes("$jwks") && keysOf.every((key) => key === "$jwks" || key === "$pad")) {
    const all = await load();
    // Publish per-key issuer metadata and duplicate kids without changing the shared test keys.
    type PublishedKey = KeyName | { key: KeyName; issuer?: unknown; kid?: string };
    const keys = (value.$jwks as PublishedKey[]).map((entry) => {
      if (typeof entry === "string") return all[entry].publicJwk;
      const { key, ...metadata } = entry;
      return { ...all[key].publicJwk, ...metadata };
    });
    return value.$pad === undefined ? { keys } : { keys, pad: "x".repeat(Number(value.$pad)) };
  }
  if (keysOf.length === 1 && keysOf[0] === "$repeat") {
    const [text, count] = value.$repeat as [string, number | string];
    return String(text).repeat(Number(count));
  }
  const entries = await Promise.all(
    Object.entries(value).map(async ([key, item]) => [key, await signAll(item)] as const),
  );
  return Object.fromEntries(entries);
}
