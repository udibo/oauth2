import { createHash, generateKeyPairSync, randomBytes, sign as nodeSign, type KeyObject } from "node:crypto";

/**
 * A software WebAuthn authenticator for identity scenarios. It encodes CBOR,
 * COSE keys, authenticator data and client data itself, over node:crypto,
 * and imports nothing from any library under test, so a bug it shares with a
 * library cannot hide that library's bug. The positive ceremonies it builds
 * are also checked against `vectors/passkey-ceremonies.json`, which comes
 * from an independent implementation.
 */

/** A CBOR item: maps are entry lists so key order and duplicates stay under the scenario's control. */
export type Cbor = number | bigint | string | Uint8Array | boolean | null | Cbor[] | { map: [Cbor, Cbor][] };

function head(major: number, length: number | bigint): Buffer {
  const n = BigInt(length);
  const m = major << 5;
  if (n < 24n) return Buffer.from([m | Number(n)]);
  if (n < 0x100n) return Buffer.from([m | 24, Number(n)]);
  if (n < 0x10000n) {
    const out = Buffer.alloc(3);
    out[0] = m | 25;
    out.writeUInt16BE(Number(n), 1);
    return out;
  }
  if (n < 0x100000000n) {
    const out = Buffer.alloc(5);
    out[0] = m | 26;
    out.writeUInt32BE(Number(n), 1);
    return out;
  }
  const out = Buffer.alloc(9);
  out[0] = m | 27;
  out.writeBigUInt64BE(n, 1);
  return out;
}

/** Encodes a CBOR item with the shortest heads, as WebAuthn's CTAP2 canonical form asks. */
export function cbor(item: Cbor): Buffer {
  if (typeof item === "number" || typeof item === "bigint") {
    const n = BigInt(item);
    return n >= 0n ? head(0, n) : head(1, -1n - n);
  }
  if (typeof item === "string") {
    const bytes = Buffer.from(item, "utf8");
    return Buffer.concat([head(3, bytes.length), bytes]);
  }
  if (item instanceof Uint8Array) return Buffer.concat([head(2, item.length), item]);
  if (item === false) return Buffer.from([0xf4]);
  if (item === true) return Buffer.from([0xf5]);
  if (item === null) return Buffer.from([0xf6]);
  if (Array.isArray(item)) return Buffer.concat([head(4, item.length), ...item.map(cbor)]);
  return Buffer.concat([head(5, item.map.length), ...item.map.flatMap(([key, value]) => [cbor(key), cbor(value)])]);
}

export type PasskeyAlg = "ES256" | "EdDSA" | "RS256";

const COSE_ALG: Record<PasskeyAlg, number> = { ES256: -7, EdDSA: -8, RS256: -257 };

interface Credential {
  alg: PasskeyAlg;
  privateKey: KeyObject;
  publicKey: KeyObject;
  credentialId: Buffer;
  userHandle: Buffer;
  rpId: string;
  signCount: number;
}

/** The COSE_Key of a public key (RFC 9053): EC2 P-256, OKP Ed25519 or RSA. */
function coseKey(alg: PasskeyAlg, publicKey: KeyObject): Cbor {
  const jwk = publicKey.export({ format: "jwk" });
  const b = (value: string | undefined): Uint8Array => Buffer.from(value ?? "", "base64url");
  switch (alg) {
    case "ES256":
      return { map: [[1, 2], [3, -7], [-1, 1], [-2, b(jwk.x)], [-3, b(jwk.y)]] };
    case "EdDSA":
      return { map: [[1, 1], [3, -8], [-1, 6], [-2, b(jwk.x)]] };
    case "RS256":
      return { map: [[1, 3], [3, -257], [-1, b(jwk.n)], [-2, b(jwk.e)]] };
  }
}

function generate(alg: PasskeyAlg): { privateKey: KeyObject; publicKey: KeyObject } {
  switch (alg) {
    case "ES256":
      return generateKeyPairSync("ec", { namedCurve: "P-256" });
    case "EdDSA":
      return generateKeyPairSync("ed25519");
    case "RS256":
      return generateKeyPairSync("rsa", { modulusLength: 2048 });
  }
}

function signWith(credential: Credential, data: Buffer): Buffer {
  return nodeSign(credential.alg === "EdDSA" ? null : "sha256", data, credential.privateKey);
}

const sha256 = (data: Buffer | string): Buffer => createHash("sha256").update(data).digest();

/** Authenticator data flags a scenario may set; anything unset takes the default. */
export interface Flags {
  up?: boolean;
  uv?: boolean;
  be?: boolean;
  bs?: boolean;
  at?: boolean;
  ed?: boolean;
}

/** Overrides shared by both ceremonies. */
interface Common {
  /** The scenario's name for the authenticator credential. */
  key: string;
  /** The origin the browser reports; the first configured origin by default. */
  origin?: string;
  /** Hashed into rpIdHash instead of the options' RP ID. */
  rp_id?: string;
  flags?: Flags;
  sign_count?: number;
  /** Members to set in clientDataJSON, after the defaults; `null` removes one. */
  client_data?: Record<string, unknown>;
  /** The exact clientDataJSON text, replacing the built one. */
  client_data_json?: string;
  /** Extension bytes (hex) appended to the authenticator data. */
  extensions_hex?: string;
  /** Bytes (hex) appended after everything else in the authenticator data. */
  trailing_hex?: string;
  /** The `id` and `rawId` the response names, base64url. */
  response_id?: string;
}

/** What `{ $webauthn: { create: options, ... } }` may set. */
export interface CreateSpec extends Common {
  create: Record<string, unknown>;
  alg?: PasskeyAlg;
  /** The credential id, base64url; random 16 bytes by default. */
  credential_id?: string;
  /** Attestation statement format and statement; `none` with `{}` by default. */
  attestation?: { fmt: string; att_stmt?: Record<string, unknown> };
  transports?: string[];
  /** Encodes this COSE key instead of the credential's own (an entry list of [label, value]). */
  cose_key?: [Cbor, Cbor][];
}

/** What `{ $webauthn: { get: options, ... } }` may set. */
export interface GetSpec extends Common {
  get: Record<string, unknown>;
  /** `altered` flips a bit of the signature; `key:<name>` signs with another credential's key. */
  signature?: string;
  /** The userHandle, base64url, or null; the credential's user by default. */
  user_handle?: string | null;
}

/** One scenario's authenticator: named credentials that live for the scenario run. */
export class Authenticator {
  readonly #credentials = new Map<string, Credential>();
  readonly #defaultOrigin: string | undefined;

  constructor(defaultOrigin?: string) {
    this.#defaultOrigin = defaultOrigin;
  }

  #origin(spec: Common): string {
    const origin = spec.origin ?? this.#defaultOrigin;
    if (origin === undefined) throw new Error("$webauthn needs origin when configure.passkeys has no origins");
    return origin;
  }

  #clientData(type: string, challenge: unknown, spec: Common): Buffer {
    if (spec.client_data_json !== undefined) return Buffer.from(spec.client_data_json, "utf8");
    const data: Record<string, unknown> = { type, challenge, origin: this.#origin(spec), crossOrigin: false };
    for (const [key, value] of Object.entries(spec.client_data ?? {})) {
      if (value === null) delete data[key];
      else data[key] = value;
    }
    return Buffer.from(JSON.stringify(data), "utf8");
  }

  #authData(rpId: string, flags: Required<Flags>, signCount: number, attested: Buffer | undefined, spec: Common): Buffer {
    const bits =
      (flags.up ? 0x01 : 0) |
      (flags.uv ? 0x04 : 0) |
      (flags.be ? 0x08 : 0) |
      (flags.bs ? 0x10 : 0) |
      (flags.at ? 0x40 : 0) |
      (flags.ed ? 0x80 : 0);
    const count = Buffer.alloc(4);
    count.writeUInt32BE(signCount >>> 0);
    return Buffer.concat([
      sha256(spec.rp_id ?? rpId),
      Buffer.from([bits]),
      count,
      attested ?? Buffer.alloc(0),
      Buffer.from(spec.extensions_hex ?? "", "hex"),
      Buffer.from(spec.trailing_hex ?? "", "hex"),
    ]);
  }

  /** A registration response (RegistrationResponseJSON) to `create` options. */
  create(spec: CreateSpec): Record<string, unknown> {
    const options = spec.create;
    const rp = options.rp as { id?: string } | undefined;
    const user = options.user as { id?: string } | undefined;
    if (typeof rp?.id !== "string" || typeof user?.id !== "string") {
      throw new Error("$webauthn.create needs registration options with rp.id and user.id");
    }
    const alg = spec.alg ?? "ES256";
    const keys = generate(alg);
    const credential: Credential = {
      alg,
      ...keys,
      credentialId: spec.credential_id === undefined ? randomBytes(16) : Buffer.from(spec.credential_id, "base64url"),
      userHandle: Buffer.from(user.id, "base64url"),
      rpId: rp.id,
      signCount: spec.sign_count ?? 0,
    };
    this.#credentials.set(spec.key, credential);
    const flags = { up: true, uv: true, be: false, bs: false, at: true, ed: false, ...spec.flags };
    const idLength = Buffer.alloc(2);
    idLength.writeUInt16BE(credential.credentialId.length);
    const attested = Buffer.concat([
      Buffer.alloc(16),
      idLength,
      credential.credentialId,
      cbor(spec.cose_key ? { map: spec.cose_key } : coseKey(alg, credential.publicKey)),
    ]);
    const authData = this.#authData(rp.id, flags, credential.signCount, flags.at ? attested : undefined, spec);
    const attestation = spec.attestation ?? { fmt: "none", att_stmt: {} };
    const attStmt: Cbor = { map: Object.entries(attestation.att_stmt ?? {}).map(([key, value]) => [key, toCbor(value)]) };
    const attestationObject = cbor({ map: [["fmt", attestation.fmt], ["attStmt", attStmt], ["authData", authData]] });
    const id = spec.response_id ?? credential.credentialId.toString("base64url");
    return {
      id,
      rawId: id,
      type: "public-key",
      response: {
        clientDataJSON: this.#clientData("webauthn.create", options.challenge, spec).toString("base64url"),
        attestationObject: attestationObject.toString("base64url"),
        transports: spec.transports ?? ["internal"],
      },
      clientExtensionResults: {},
      authenticatorAttachment: "platform",
    };
  }

  /** An authentication response (AuthenticationResponseJSON) to `get` options. */
  get(spec: GetSpec): Record<string, unknown> {
    const options = spec.get;
    const credential = this.#credentials.get(spec.key);
    if (!credential) throw new Error(`$webauthn.get: no credential ${spec.key}; create it first`);
    const rpId = typeof options.rpId === "string" ? options.rpId : credential.rpId;
    credential.signCount = spec.sign_count ?? (credential.signCount === 0 ? 0 : credential.signCount + 1);
    const flags = { up: true, uv: true, be: false, bs: false, at: false, ed: false, ...spec.flags };
    const authData = this.#authData(rpId, flags, credential.signCount, undefined, spec);
    const clientData = this.#clientData("webauthn.get", options.challenge, spec);
    let signer = credential;
    if (spec.signature?.startsWith("key:")) {
      const other = this.#credentials.get(spec.signature.slice(4));
      if (!other) throw new Error(`$webauthn.get: no credential ${spec.signature.slice(4)} to sign with`);
      signer = other;
    }
    const signature = signWith(signer, Buffer.concat([authData, sha256(clientData)]));
    if (spec.signature === "altered") signature[signature.length - 1]! ^= 0x01;
    const id = spec.response_id ?? credential.credentialId.toString("base64url");
    return {
      id,
      rawId: id,
      type: "public-key",
      response: {
        clientDataJSON: clientData.toString("base64url"),
        authenticatorData: authData.toString("base64url"),
        signature: signature.toString("base64url"),
        userHandle: spec.user_handle === undefined ? credential.userHandle.toString("base64url") : spec.user_handle,
      },
      clientExtensionResults: {},
      authenticatorAttachment: "platform",
    };
  }

  /** The credential id (base64url) of a named credential, for scenarios that compare it. */
  credentialId(key: string): string {
    const credential = this.#credentials.get(key);
    if (!credential) throw new Error(`no credential ${key}`);
    return credential.credentialId.toString("base64url");
  }

  /** The COSE algorithm number of a named credential. */
  static coseAlg(alg: PasskeyAlg): number {
    return COSE_ALG[alg];
  }
}

/** Plain JSON to CBOR for attestation statements: `{ $bytes: hex }` is a byte string. */
function toCbor(value: unknown): Cbor {
  if (value === null || typeof value === "boolean" || typeof value === "number" || typeof value === "string") return value;
  if (Array.isArray(value)) return value.map(toCbor);
  const record = value as Record<string, unknown>;
  if (typeof record.$bytes === "string" && Object.keys(record).length === 1) return Buffer.from(record.$bytes, "hex");
  return { map: Object.entries(record).map(([key, inner]) => [key, toCbor(inner)]) };
}

/**
 * Replaces every `{ $webauthn: spec }` inside `value` with the response the
 * authenticator builds, and `{ $credential_id: key }` with that credential's id.
 */
export function authenticate(value: unknown, authenticator: Authenticator): unknown {
  if (Array.isArray(value)) return value.map((item) => authenticate(item, authenticator));
  if (typeof value !== "object" || value === null) return value;
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record);
  if (keys.length === 1 && keys[0] === "$webauthn") {
    const spec = record.$webauthn as CreateSpec | GetSpec;
    if ("create" in spec) return authenticator.create(spec);
    if ("get" in spec) return authenticator.get(spec);
    throw new Error("$webauthn needs create or get");
  }
  if (keys.length === 1 && keys[0] === "$credential_id") return authenticator.credentialId(String(record.$credential_id));
  return Object.fromEntries(Object.entries(record).map(([key, inner]) => [key, authenticate(inner, authenticator)]));
}

/** Replaces every `{ $credential_id: key }` inside an expectation with that credential's id. */
export function credentialIds(value: unknown, authenticator: Authenticator): unknown {
  if (Array.isArray(value)) return value.map((item) => credentialIds(item, authenticator));
  if (typeof value !== "object" || value === null) return value;
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record);
  if (keys.length === 1 && keys[0] === "$credential_id") return authenticator.credentialId(String(record.$credential_id));
  return Object.fromEntries(Object.entries(record).map(([key, inner]) => [key, credentialIds(inner, authenticator)]));
}
