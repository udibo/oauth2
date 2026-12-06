/**
 * A software WebAuthn authenticator for tests: it answers registration and
 * authentication options with real, signed responses, the way a browser and a
 * platform authenticator would.
 *
 * @module
 */

import type {
  PasskeyAuthenticationOptions,
  PasskeyAuthenticationResponse,
  PasskeyRegistrationOptions,
  PasskeyRegistrationResponse,
} from "../identity/passkeys/service.ts";
import { base64urlEncode } from "../utils/crypto.ts";

/**
 * A signature algorithm {@link TestPasskeyAuthenticator} can create passkeys
 * with. The ML-DSA algorithms need a runtime whose WebCrypto implements
 * ML-DSA, such as Node 24.7 or later.
 */
export type TestPasskeyAlgorithm =
  | "ES256"
  | "EdDSA"
  | "ML-DSA-44"
  | "ML-DSA-65"
  | "ML-DSA-87";

/** Options for {@link TestPasskeyAuthenticator}. */
export interface TestPasskeyAuthenticatorOptions {
  /** The origin the simulated browser reports, such as `https://login.example.com`. */
  origin: string;
  /**
   * The algorithms the authenticator can create passkeys with. Like a real
   * authenticator, it uses the first of the relying party's
   * `pubKeyCredParams` it supports, and refuses to register when there is
   * none. Defaults to `["ES256"]`.
   */
  algorithms?: readonly TestPasskeyAlgorithm[];
  /** Whether the authenticator verifies the person (the UV flag). Defaults to `true`. */
  userVerified?: boolean;
  /**
   * Whether passkeys are synced (backup-eligible and backed up), like a
   * password manager's. Defaults to `true`. `false` behaves like a security key.
   */
  synced?: boolean;
  /**
   * Whether the signature counter increases on each use, like a security key.
   * Defaults to `false`: synced passkeys report `0`.
   */
  countSignatures?: boolean;
}

/** Per-call overrides for {@link TestPasskeyAuthenticator.authenticate}. */
export interface TestPasskeyAuthenticateOptions {
  /** Use this credential instead of the first one the options allow. */
  credentialId?: string;
  /** Report this origin instead of the authenticator's, as a phishing page would. */
  origin?: string;
  /** Override the UV flag for this assertion. */
  userVerified?: boolean;
  /**
   * Report a cross-origin ceremony (`crossOrigin` true) run in an iframe
   * under this top-level origin.
   */
  topOrigin?: string;
  /**
   * Report this `crossOrigin` value instead of the one `topOrigin` implies,
   * as a browser that omits `topOrigin` or a misbehaving client would.
   */
  crossOrigin?: boolean;
  /** Report this sign count instead of the next one. */
  signCount?: number;
  /**
   * Report the passkey as synced (backup-eligible and backed up) or not for
   * this assertion, as an authenticator whose backup eligibility changed
   * since registration would.
   */
  synced?: boolean;
}

/** A credential the {@link TestPasskeyAuthenticator} holds. */
export interface TestPasskeyCredential {
  /** The credential id, base64url. */
  credentialId: string;
  /** The RP ID it was created for. */
  rpId: string;
  /** The user handle, base64url. */
  userHandle: string;
  /** The current signature counter. */
  signCount: number;
  /** The algorithm the credential signs with. */
  algorithm: TestPasskeyAlgorithm;
}

/** Per-call overrides for {@link TestPasskeyAuthenticator.register}. */
export interface TestPasskeyRegisterOptions {
  /** Report this origin instead of the authenticator's, as a phishing page would. */
  origin?: string;
  /**
   * Create the passkey with this algorithm even when the relying party did
   * not ask for it, as a misbehaving client could.
   */
  algorithm?: TestPasskeyAlgorithm;
  /**
   * Declare this COSE algorithm id in the public key instead of the key's
   * real one, as a malformed or hostile client could, for testing that a
   * server refuses a key whose type does not match its declared algorithm.
   */
  coseAlgorithm?: number;
  /**
   * Send this attestation statement instead of `none`, as an authenticator
   * that volunteers one the relying party did not request would.
   */
  attestation?: { format: string; statement: Map<string, unknown> };
  /**
   * Report a cross-origin ceremony (`crossOrigin` true) run in an iframe
   * under this top-level origin.
   */
  topOrigin?: string;
  /**
   * Report this `crossOrigin` value instead of the one `topOrigin` implies,
   * as a browser that omits `topOrigin` or a misbehaving client would.
   */
  crossOrigin?: boolean;
}

interface HeldCredential extends TestPasskeyCredential {
  privateKey: CryptoKey;
}

const COSE_ALGORITHMS: Record<TestPasskeyAlgorithm, number> = {
  ES256: -7,
  EdDSA: -8,
  "ML-DSA-44": -48,
  "ML-DSA-65": -49,
  "ML-DSA-87": -50,
};

/**
 * A software authenticator for tests. {@link register} answers
 * `PasskeyService.startRegistration` options and {@link authenticate} answers
 * `startAuthentication` options with responses `PasskeyService` verifies like
 * a browser's. Keys are P-256 (ES256) unless `algorithms` says otherwise, and
 * the attestation format is `none`.
 *
 * @example
 * ```ts
 * import { TestPasskeyAuthenticator } from "@udibo/oauth2/testing";
 * import type { PasskeyRegistrationOptions } from "@udibo/oauth2/identity/passkeys";
 *
 * declare const options: PasskeyRegistrationOptions;
 * const authenticator = new TestPasskeyAuthenticator({
 *   origin: "https://login.example.com",
 * });
 * const response = await authenticator.register(options);
 * ```
 */
export class TestPasskeyAuthenticator {
  readonly #origin: string;
  readonly #userVerified: boolean;
  readonly #synced: boolean;
  readonly #countSignatures: boolean;
  readonly #algorithms: readonly TestPasskeyAlgorithm[];
  readonly #credentials: HeldCredential[] = [];

  /** Creates an authenticator with no credentials. */
  constructor(options: TestPasskeyAuthenticatorOptions) {
    this.#origin = options.origin;
    this.#userVerified = options.userVerified ?? true;
    this.#synced = options.synced ?? true;
    this.#countSignatures = options.countSignatures ?? false;
    this.#algorithms = [...(options.algorithms ?? ["ES256"])];
  }

  /** The credentials created so far. */
  get credentials(): TestPasskeyCredential[] {
    return this.#credentials.map(
      ({ credentialId, rpId, userHandle, signCount, algorithm }) => ({
        credentialId,
        rpId,
        userHandle,
        signCount,
        algorithm,
      }),
    );
  }

  /**
   * Create a credential for the options' RP ID and user, and return the
   * response `navigator.credentials.create()` would.
   *
   * @throws {Error} when the authenticator supports none of the options'
   * `pubKeyCredParams`, as `navigator.credentials.create()` would.
   */
  async register(
    options: PasskeyRegistrationOptions,
    overrides: TestPasskeyRegisterOptions = {},
  ): Promise<PasskeyRegistrationResponse> {
    const rpId = options.rp.id;
    if (!rpId) throw new TypeError("registration options carry no rp.id");
    const algorithm = overrides.algorithm ?? this.#chooseAlgorithm(options);
    const { privateKey, coseKey } = await createKey(
      algorithm,
      overrides.coseAlgorithm,
    );
    const credentialIdBytes = crypto.getRandomValues(new Uint8Array(16));
    const credentialId = base64urlEncode(credentialIdBytes);
    const signCount = this.#countSignatures ? 1 : 0;
    const attestedCredential = concat(
      new Uint8Array(16),
      new Uint8Array([
        credentialIdBytes.length >> 8,
        credentialIdBytes.length & 0xff,
      ]),
      credentialIdBytes,
      coseKey,
    );
    const authenticatorData = concat(
      await this.#authenticatorDataHeader(
        rpId,
        signCount,
        this.#userVerified,
        this.#synced,
        true,
      ),
      attestedCredential,
    );
    const clientDataJSON = clientData(
      "webauthn.create",
      options.challenge,
      overrides.origin ?? this.#origin,
      overrides.topOrigin,
      overrides.crossOrigin,
    );
    const attestationObject = encodeCbor(
      new Map<string, unknown>([
        ["fmt", overrides.attestation?.format ?? "none"],
        ["attStmt", overrides.attestation?.statement ?? new Map()],
        ["authData", authenticatorData],
      ]),
    );
    this.#credentials.push({
      credentialId,
      rpId,
      userHandle: options.user.id,
      signCount,
      algorithm,
      privateKey,
    });
    return {
      id: credentialId,
      rawId: credentialId,
      type: "public-key",
      clientExtensionResults: {},
      authenticatorAttachment: "platform",
      response: {
        clientDataJSON: base64urlEncode(clientDataJSON),
        attestationObject: base64urlEncode(attestationObject),
        transports: ["internal", "hybrid"],
      },
    };
  }

  /**
   * Sign the options' challenge with a held credential and return the
   * response `navigator.credentials.get()` would.
   *
   * @throws {Error} when no held credential matches the options.
   */
  async authenticate(
    options: PasskeyAuthenticationOptions,
    overrides: TestPasskeyAuthenticateOptions = {},
  ): Promise<PasskeyAuthenticationResponse> {
    const allowed = new Set(
      (options.allowCredentials ?? []).map((credential) => credential.id),
    );
    const credential = this.#credentials.find(
      (candidate) =>
        candidate.rpId === options.rpId &&
        (overrides.credentialId === undefined
          ? allowed.size === 0 || allowed.has(candidate.credentialId)
          : candidate.credentialId === overrides.credentialId),
    );
    if (!credential) throw new Error("no matching test passkey");
    if (this.#countSignatures) credential.signCount += 1;
    const authenticatorData = await this.#authenticatorDataHeader(
      credential.rpId,
      overrides.signCount ?? credential.signCount,
      overrides.userVerified ?? this.#userVerified,
      overrides.synced ?? this.#synced,
      false,
    );
    const clientDataJSON = clientData(
      "webauthn.get",
      options.challenge,
      overrides.origin ?? this.#origin,
      overrides.topOrigin,
      overrides.crossOrigin,
    );
    const signed = concat(
      authenticatorData,
      new Uint8Array(
        await crypto.subtle.digest("SHA-256", toBuffer(clientDataJSON)),
      ),
    );
    const signature = await sign(
      credential.algorithm,
      credential.privateKey,
      signed,
    );
    return {
      id: credential.credentialId,
      rawId: credential.credentialId,
      type: "public-key",
      clientExtensionResults: {},
      authenticatorAttachment: "platform",
      response: {
        clientDataJSON: base64urlEncode(clientDataJSON),
        authenticatorData: base64urlEncode(authenticatorData),
        signature: base64urlEncode(signature),
        userHandle: credential.userHandle,
      },
    };
  }

  #chooseAlgorithm(options: PasskeyRegistrationOptions): TestPasskeyAlgorithm {
    for (const param of options.pubKeyCredParams) {
      const supported = this.#algorithms.find(
        (algorithm) => COSE_ALGORITHMS[algorithm] === param.alg,
      );
      if (supported) return supported;
    }
    throw new Error(
      "the test authenticator supports none of the requested algorithms",
    );
  }

  async #authenticatorDataHeader(
    rpId: string,
    signCount: number,
    userVerified: boolean,
    synced: boolean,
    attestedCredentialData: boolean,
  ): Promise<Uint8Array> {
    const rpIdHash = new Uint8Array(
      await crypto.subtle.digest(
        "SHA-256",
        toBuffer(new TextEncoder().encode(rpId)),
      ),
    );
    const flags =
      0x01 |
      (userVerified ? 0x04 : 0) |
      (synced ? 0x08 | 0x10 : 0) |
      (attestedCredentialData ? 0x40 : 0);
    const counter = new Uint8Array(4);
    new DataView(counter.buffer).setUint32(0, signCount);
    return concat(rpIdHash, new Uint8Array([flags]), counter);
  }
}

async function createKey(
  algorithm: TestPasskeyAlgorithm,
  declaredAlgorithm: number | undefined,
): Promise<{ privateKey: CryptoKey; coseKey: Uint8Array }> {
  const alg = declaredAlgorithm ?? COSE_ALGORITHMS[algorithm];
  if (algorithm === "ES256") {
    const keyPair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const point = new Uint8Array(
      await crypto.subtle.exportKey("raw", keyPair.publicKey),
    );
    return {
      privateKey: keyPair.privateKey,
      coseKey: encodeCbor(
        new Map<number, unknown>([
          [1, 2],
          [3, alg],
          [-1, 1],
          [-2, point.slice(1, 33)],
          [-3, point.slice(33, 65)],
        ]),
      ),
    };
  }
  if (algorithm === "EdDSA") {
    const keyPair = (await crypto.subtle.generateKey("Ed25519", true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const publicKey = new Uint8Array(
      await crypto.subtle.exportKey("raw", keyPair.publicKey),
    );
    return {
      privateKey: keyPair.privateKey,
      coseKey: encodeCbor(
        new Map<number, unknown>([
          [1, 1],
          [3, alg],
          [-1, 6],
          [-2, publicKey],
        ]),
      ),
    };
  }
  const keyPair = (await crypto.subtle.generateKey({ name: algorithm }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const publicKey = new Uint8Array(
    await crypto.subtle.exportKey("raw-public" as "raw", keyPair.publicKey),
  );
  return {
    privateKey: keyPair.privateKey,
    coseKey: encodeCbor(
      new Map<number, unknown>([
        [1, 7],
        [3, alg],
        [-1, publicKey],
      ]),
    ),
  };
}

async function sign(
  algorithm: TestPasskeyAlgorithm,
  privateKey: CryptoKey,
  data: Uint8Array,
): Promise<Uint8Array> {
  if (algorithm === "ES256") {
    const raw = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        privateKey,
        toBuffer(data),
      ),
    );
    return derSignature(raw);
  }
  const name = algorithm === "EdDSA" ? "Ed25519" : algorithm;
  return new Uint8Array(
    await crypto.subtle.sign({ name }, privateKey, toBuffer(data)),
  );
}

function clientData(
  type: string,
  challenge: string,
  origin: string,
  topOrigin: string | undefined,
  crossOrigin: boolean | undefined,
): Uint8Array {
  return new TextEncoder().encode(
    JSON.stringify({
      type,
      challenge,
      origin,
      crossOrigin: crossOrigin ?? topOrigin !== undefined,
      ...(topOrigin === undefined ? {} : { topOrigin }),
    }),
  );
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(
    parts.reduce((size, part) => size + part.length, 0),
  );
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function toBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.slice().buffer;
}

function derSignature(raw: Uint8Array): Uint8Array {
  const integer = (bytes: Uint8Array): Uint8Array => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start += 1;
    const trimmed = bytes.slice(start);
    const padded =
      (trimmed[0] ?? 0) & 0x80 ? concat(new Uint8Array([0]), trimmed) : trimmed;
    return concat(new Uint8Array([0x02, padded.length]), padded);
  };
  const body = concat(integer(raw.slice(0, 32)), integer(raw.slice(32)));
  return concat(new Uint8Array([0x30, body.length]), body);
}

function encodeCbor(value: unknown): Uint8Array {
  if (typeof value === "number") {
    return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value);
  }
  if (typeof value === "string") {
    const bytes = new TextEncoder().encode(value);
    return concat(cborHead(3, bytes.length), bytes);
  }
  if (value instanceof Uint8Array) {
    return concat(cborHead(2, value.length), value);
  }
  if (value instanceof Map) {
    const entries = [...value.entries()].flatMap(([key, entry]) => [
      encodeCbor(key),
      encodeCbor(entry),
    ]);
    return concat(cborHead(5, value.size), ...entries);
  }
  throw new TypeError("unsupported CBOR value");
}

function cborHead(major: number, length: number): Uint8Array {
  const type = major << 5;
  if (length < 24) return new Uint8Array([type | length]);
  if (length < 0x100) return new Uint8Array([type | 24, length]);
  return new Uint8Array([type | 25, length >> 8, length & 0xff]);
}
