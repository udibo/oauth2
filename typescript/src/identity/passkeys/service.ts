/**
 * The passkey orchestrator: WebAuthn registration and authentication
 * ceremonies over an app-owned {@link PasskeyStore} and
 * {@link PasskeyChallengeStore}. Cryptographic verification is delegated to
 * `@simplewebauthn/server`; this layer owns the policy around it — no
 * attestation, discoverable credentials, single-use challenges, a per-user
 * cap, sign-count clone detection, and the usual identity seams.
 *
 * @module
 */

import { rejectLegacyTime } from "../../utils/_time-options.ts";
import { enforces } from "../_options.ts";
import { type Clock, systemClock } from "../../utils/clock.ts";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import {
  decodeCredentialPublicKey,
  isoBase64URL,
  isoCBOR,
} from "@simplewebauthn/server/helpers";
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";

import { base64urlEncode, randomToken } from "../../utils/crypto.ts";
import { IdentityError } from "../errors.ts";
import {
  dispatchIdentityEvent,
  type IdentityEvent,
  type IdentityEventHook,
} from "../events.ts";
import { enforceRateLimit, type RateLimiter } from "../rate-limit.ts";

/**
 * The options a browser passes to `navigator.credentials.create()`, in the
 * W3C JSON form (`PublicKeyCredential.parseCreationOptionsFromJSON`).
 */
export type PasskeyRegistrationOptions = PublicKeyCredentialCreationOptionsJSON;

/**
 * The options a browser passes to `navigator.credentials.get()`, in the W3C
 * JSON form (`PublicKeyCredential.parseRequestOptionsFromJSON`).
 */
export type PasskeyAuthenticationOptions =
  PublicKeyCredentialRequestOptionsJSON;

/** The browser's `navigator.credentials.create()` result, as `toJSON()` serializes it. */
export type PasskeyRegistrationResponse = RegistrationResponseJSON;

/** The browser's `navigator.credentials.get()` result, as `toJSON()` serializes it. */
export type PasskeyAuthenticationResponse = AuthenticationResponseJSON;

/**
 * Who the ceremony is for. A passkey is bound to `id` (the RP ID) forever, so
 * pass it as explicit configuration — the registrable host your sign-in page
 * is served on — and never derive it from a request's `Host` header.
 */
export interface PasskeyRelyingParty {
  /** The RP ID: a host such as `login.example.com`, with no scheme or port. */
  id: string;
  /** The name a browser may show in its passkey prompt. */
  name: string;
  /**
   * Every origin a response may come from, such as
   * `https://login.example.com`. A response from any other origin is
   * refused — this check is what makes a passkey phishing-resistant. Each
   * entry must be a serialised https origin (or plain http on `localhost` or
   * a `*.localhost` host, with any port, for development) whose host is the
   * RP ID or a subdomain of it; any other entry throws a `TypeError` when a
   * ceremony starts or finishes.
   */
  origins: readonly string[];
  /**
   * Origins on other domains that may use this RP ID through WebAuthn
   * related origin requests, such as a customer's own domain
   * `https://login.shop.example` for the RP ID `login.example.com`. A
   * response from one of these is accepted like one from `origins`. Each
   * entry must be a serialised https origin (or plain http on `localhost` or
   * a `*.localhost` host), with any host. Browsers allow such a ceremony
   * only when `https://{id}/.well-known/webauthn` lists the origin, so
   * publish that document with the same list. Empty by default.
   */
  relatedOrigins?: readonly string[];
  /**
   * The top-level origins a cross-origin ceremony may run under. A response
   * from an iframe (`crossOrigin` true) is accepted only when its
   * `topOrigin` is one of these. Empty by default, so a ceremony embedded in
   * another site's page is refused. A browser that does not report
   * `topOrigin` cannot complete a cross-origin ceremony at all. Each entry
   * must be a serialised http or https origin such as
   * `https://app.example.net`, with no path or trailing slash. The browser's
   * permissions policy must also allow the embedded ceremony; this check is
   * a second layer on what the browser reports.
   */
  topOrigins?: readonly string[];
}

/**
 * Whether a ceremony must verify the user (a PIN, biometric or device
 * unlock), not just their presence. `"preferred"` asks for it, accepts a
 * passkey without it and reports whether it happened, so security keys
 * without a PIN still work. `"required"` refuses a registration or sign-in
 * whose authenticator did not verify the user; use it when a passkey is the
 * only sign-in factor.
 */
export type PasskeyUserVerification = "preferred" | "required";

/** The account a new passkey is created for. */
export interface PasskeyUser {
  /**
   * Your stable user id. It becomes the credential's user handle (UTF-8, at
   * most 64 bytes), so a passkey signs in the same account even after the
   * person changes their email or username. Do not use personal data here.
   */
  id: string;
  /** The account name a passkey manager shows, typically an email or username. */
  name: string;
  /** A friendlier name a passkey manager may show. Defaults to `name`. */
  displayName?: string;
}

/** A stored passkey, as {@link PasskeyStore} persists it. Nothing here is secret. */
export interface Passkey {
  /**
   * The credential id, base64url. Chosen by the registering client, not by
   * the server, so it must be unique across every row
   * {@link PasskeyStore.findPasskey} can return.
   */
  credentialId: string;
  /** The account this passkey signs in to. */
  userId: string;
  /** The RP ID the passkey was created under; it can be used only there. */
  rpId: string;
  /** The COSE-encoded public key. */
  publicKey: Uint8Array;
  /** The last signature counter seen. Synced passkeys always report `0`. */
  signCount: number;
  /** Transport hints the browser reported (`internal`, `hybrid`, `usb`, …). */
  transports: string[];
  /**
   * The authenticator model id the authenticator *claims*. Unattested, so
   * treat it as a display hint only — never as a security decision.
   */
  aaguid: string;
  /**
   * Whether the passkey may be synced between devices (the backup-eligible
   * flag). `false` means it is bound to one device or security key.
   */
  multiDevice: boolean;
  /** Whether the passkey was synced or backed up when last seen. */
  backedUp: boolean;
  /** A label the person can recognize and change. */
  name: string;
  /** When it was registered. */
  createdAt: Date;
  /** When it last signed in, or `null` when never. */
  lastUsedAt: Date | null;
}

/** The server-side half of one ceremony, held in a {@link PasskeyChallengeStore}. */
export interface PasskeyChallenge {
  /** The base64url challenge the browser must sign. */
  challenge: string;
  /** Which ceremony issued it; a challenge never crosses ceremonies. */
  ceremony: "registration" | "authentication";
  /** The RP ID the ceremony runs under. */
  rpId: string;
  /**
   * The user the ceremony is bound to: always set for registration, set for
   * authentication only when the user was already identified (a second
   * factor or a re-authentication).
   */
  userId?: string;
  /** Epoch milliseconds after which the challenge is refused. */
  expiresAtMs: number;
}

/**
 * App-owned, short-lived storage for ceremony challenges. {@link take} **must
 * be atomic** — read and delete in one step (Redis `GETDEL`, a `DELETE …
 * RETURNING`) — because that is what makes each challenge single-use under
 * concurrent submission. Expire entries yourself at or after `expiresAtMs`.
 */
export interface PasskeyChallengeStore {
  /** Store a challenge under an unguessable ceremony id. */
  put(ceremonyId: string, challenge: PasskeyChallenge): Promise<void>;
  /** Atomically remove and return the challenge, or `undefined` when absent. */
  take(ceremonyId: string): Promise<PasskeyChallenge | undefined>;
}

/** What {@link PasskeyStore.addPasskey} did. */
export type PasskeyAddResult = "added" | "duplicate" | "limit_reached";

/** A verified use of a passkey, for {@link PasskeyStore.recordUse}. */
export interface PasskeyUse {
  /** The sign count read before verification — the compare-and-set guard. */
  previousSignCount: number;
  /** The sign count the authenticator just reported. */
  signCount: number;
  /** The backup state the authenticator just reported. */
  backedUp: boolean;
  /** When the passkey was used. */
  usedAt: Date;
}

/**
 * App-owned persistence for {@link PasskeyService}. Implement it over your
 * database; {@link MemoryPasskeyStore} ships for development and tests.
 * Public keys are not secrets, so nothing here needs encryption.
 *
 * Two methods are concurrency guards and **must be atomic**:
 * {@link addPasskey} (uniqueness of the credential id and the per-user cap in
 * one statement or transaction) and {@link recordUse} (a conditional update on
 * the previous sign count).
 */
export interface PasskeyStore {
  /** The user's passkeys, oldest first; only those under `rpId` when given. */
  listPasskeys(userId: string, rpId?: string): Promise<Passkey[]>;
  /**
   * The passkey with this credential id, or `undefined`. Credential ids are
   * chosen by the registering client, so the uniqueness {@link addPasskey}
   * enforces must span everything this lookup searches — never narrower.
   */
  findPasskey(credentialId: string): Promise<Passkey | undefined>;
  /**
   * Insert the passkey unless its credential id already exists
   * (`"duplicate"`) or the user already holds `limit` passkeys
   * (`"limit_reached"`).
   */
  addPasskey(passkey: Passkey, limit: number): Promise<PasskeyAddResult>;
  /**
   * Record a sign-in: set the sign count, backup state, and last-used time,
   * but only while the stored sign count still equals
   * `use.previousSignCount`. Return whether the row changed — `false` when
   * the passkey was removed meanwhile, so a removed passkey cannot finish one
   * last sign-in.
   */
  recordUse(credentialId: string, use: PasskeyUse): Promise<boolean>;
  /** Rename one of the user's passkeys; `false` when it is not theirs. */
  renamePasskey(
    userId: string,
    credentialId: string,
    name: string,
  ): Promise<boolean>;
  /** Delete one of the user's passkeys; `false` when it is not theirs. */
  removePasskey(userId: string, credentialId: string): Promise<boolean>;
}

/**
 * A signature algorithm a passkey may use, by its COSE name. ML-DSA-44, -65
 * and -87 are the post-quantum ML-DSA signatures (FIPS 204, RFC 9964); the
 * others are elliptic-curve or RSA signatures.
 */
export type PasskeyAlgorithm =
  | "ML-DSA-44"
  | "ML-DSA-65"
  | "ML-DSA-87"
  | "EdDSA"
  | "ES256"
  | "RS256";

/**
 * The algorithms {@link PasskeyService} offers when `algorithms` is not set,
 * most preferred first. Spread it to add an algorithm without restating the
 * rest, such as `["ML-DSA-44", ...DEFAULT_PASSKEY_ALGORITHMS]`.
 */
export const DEFAULT_PASSKEY_ALGORITHMS: readonly PasskeyAlgorithm[] =
  Object.freeze(["EdDSA", "ES256", "RS256"]);

/** Options for {@link PasskeyService}. */
export interface PasskeyServiceOptions {
  /** Where passkeys live. */
  store: PasskeyStore;
  /** Where in-flight ceremony challenges live. */
  challenges: PasskeyChallengeStore;
  /** The most passkeys one user may register. Defaults to `25`. */
  maxPasskeysPerUser?: number;
  /** How long a ceremony stays open, in milliseconds. Defaults to five minutes. */
  challengeTtlMs?: number;
  /**
   * The algorithms a new passkey may use, most preferred first. They are sent
   * as `pubKeyCredParams`; the authenticator uses the first one it supports,
   * and a registration made with any other, or with a key whose type does
   * not match its declared algorithm, is refused. Passkeys already stored
   * keep signing in whatever their algorithm, so changing the list never
   * locks anyone out. Defaults to {@link DEFAULT_PASSKEY_ALGORITHMS}.
   *
   * The ML-DSA algorithms need a runtime whose WebCrypto implements ML-DSA,
   * such as Node 24.7 or later; elsewhere registration throws a `TypeError`
   * rather than store a passkey that could never sign in. Stored ML-DSA
   * passkeys also need that runtime to sign in, so keep it once any exist.
   */
  algorithms?: readonly PasskeyAlgorithm[];
  /**
   * Throttles {@link PasskeyService.finishAuthentication}: per user for a
   * ceremony bound to one, and per the caller's `rateLimitKey` for passkey
   * sign-in (unthrottled here without one — put your own per-IP limit in
   * front). Every finish counts, including one naming no live ceremony, so a
   * caller cannot flood `passkey.verify.failed` events. Excess attempts emit
   * `passkey.verify.rate_limited` and, under `protectionMode: "enforce"`,
   * throw `IdentityError` `rate_limited`.
   */
  rateLimiter?: RateLimiter;
  /** `"enforce"` (default) applies the rate limit; `"log-only"` only reports it. */
  protectionMode?: "enforce" | "log-only";
  /** Receives `passkey.*` {@link IdentityEvent}s for audit capture. */
  onEvent?: IdentityEventHook;
  /** Time source for ceremony expiry and passkey timestamps. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
  /**
   * Whether registration and sign-in require user verification. Defaults to
   * `"preferred"`.
   */
  userVerification?: PasskeyUserVerification;
}

/** A started ceremony: send `options` to the browser and keep `ceremonyId`. */
export interface PasskeyCeremony<Options> {
  /**
   * The key the challenge is stored under. Bind it to the browser that started
   * the ceremony — an HttpOnly cookie, a server session — and pass it back to
   * the matching `finish*` call.
   */
  ceremonyId: string;
  /** What the browser needs for `navigator.credentials`. */
  options: Options;
}

/** Arguments for {@link PasskeyService.startRegistration}. */
export interface StartPasskeyRegistrationOptions {
  /** The relying party the passkey binds to. */
  relyingParty: PasskeyRelyingParty;
  /** The signed-in account the passkey is for. */
  user: PasskeyUser;
}

/** Arguments for {@link PasskeyService.finishRegistration}. */
export interface FinishPasskeyRegistrationOptions {
  /** The same relying party the ceremony started with. */
  relyingParty: PasskeyRelyingParty;
  /** From {@link PasskeyService.startRegistration}. */
  ceremonyId: string;
  /** The signed-in account; must be the one the ceremony started for. */
  userId: string;
  /** The browser's response. */
  response: PasskeyRegistrationResponse;
  /** A label for the new passkey. Defaults to `"Passkey"`. */
  name?: string;
}

/**
 * Why a registration was refused:
 *
 * - `"expired_challenge"` — the ceremony id is unknown, spent, or expired.
 * - `"invalid"` — the response failed verification, or belongs to another
 *   user, relying party, or ceremony.
 * - `"duplicate"` — this credential is already registered.
 * - `"limit_reached"` — the user already holds the maximum number of passkeys.
 */
export type PasskeyRegistrationFailureReason =
  | "expired_challenge"
  | "invalid"
  | "duplicate"
  | "limit_reached";

/** The result of {@link PasskeyService.finishRegistration}. */
export type PasskeyRegistration =
  | { registered: false; reason: PasskeyRegistrationFailureReason }
  | {
      registered: true;
      /** The stored passkey. */
      passkey: Passkey;
      /** Whether the person was verified (PIN or biometric) while creating it. */
      userVerified: boolean;
    };

/** Arguments for {@link PasskeyService.startAuthentication}. */
export interface StartPasskeyAuthenticationOptions {
  /** The relying party to authenticate against. */
  relyingParty: PasskeyRelyingParty;
  /**
   * The already-identified user, for a second factor or re-authentication.
   * Their passkeys are listed in `allowCredentials`. Omit it for passkey
   * sign-in, which lists nothing and so cannot reveal whether an account
   * exists.
   */
  userId?: string;
}

/** Arguments for {@link PasskeyService.finishAuthentication}. */
export interface FinishPasskeyAuthenticationOptions {
  /** The same relying party the ceremony started with. */
  relyingParty: PasskeyRelyingParty;
  /** From {@link PasskeyService.startAuthentication}. */
  ceremonyId: string;
  /** The browser's response. */
  response: PasskeyAuthenticationResponse;
  /**
   * The user this sign-in must belong to — required whenever a user is
   * already identified (a second factor, a re-authentication). The ceremony
   * must have been started for exactly this user; one started without a user
   * is refused, so a person cannot answer someone else's challenge with their
   * own passkey. Omit it only for passkey sign-in.
   */
  userId?: string;
  /**
   * The rate-limit key for a sign-in with no identified user, such as
   * `${tenantId}:${clientIp}`. Without it, only ceremonies bound to a user are
   * throttled (per user); credential ids are never used as keys, since anyone
   * who learns one could exhaust its owner's budget.
   */
  rateLimitKey?: string;
}

/**
 * Why an authentication was refused. Internal detail — tell the person only
 * that the passkey did not work:
 *
 * - `"expired_challenge"` — the ceremony id is unknown, spent, or expired.
 * - `"unknown_passkey"` — no stored passkey has this credential id under
 *   this relying party.
 * - `"invalid"` — the signature, origin, RP ID, challenge, user-presence flag,
 *   or user handle did not verify, or the passkey is not the bound user's.
 * - `"sign_count"` — the authenticator's counter went backwards: a possible
 *   cloned authenticator. Worth an alert.
 * - `"replayed"` — a concurrent sign-in already advanced this passkey.
 */
export type PasskeyVerifyFailureReason =
  | "expired_challenge"
  | "unknown_passkey"
  | "invalid"
  | "sign_count"
  | "replayed";

/** The result of {@link PasskeyService.finishAuthentication}. */
export type PasskeyVerification =
  | { valid: false; reason: PasskeyVerifyFailureReason }
  | {
      valid: true;
      /** The account the passkey belongs to. */
      userId: string;
      /** The passkey, with its use recorded. */
      passkey: Passkey;
      /**
       * Whether the authenticator verified the person (PIN or biometric). A
       * user-verified passkey is a multi-factor authenticator on its own;
       * without it, the passkey proves possession only.
       */
      userVerified: boolean;
    };

/**
 * The RFC 8176 / OpenID EAP `amr` value for a passkey: proof of possession of
 * a key. `hwk` and `swk` would claim to know where the key lives, which an
 * unattested passkey cannot show.
 */
export const PASSKEY_AMR = "pop";

const DEFAULT_MAX_PASSKEYS = 25;
const DEFAULT_CHALLENGE_TTL_MS = 5 * 60 * 1000;
const MAX_NAME_LENGTH = 64;
const MAX_USER_HANDLE_BYTES = 64;
const COSE_ALGORITHM_IDS: Readonly<Record<PasskeyAlgorithm, number>> = {
  "ML-DSA-44": -48,
  "ML-DSA-65": -49,
  "ML-DSA-87": -50,
  EdDSA: -8,
  ES256: -7,
  RS256: -257,
};
const ML_DSA_PUBLIC_KEY_BYTES: Readonly<
  Partial<Record<PasskeyAlgorithm, number>>
> = {
  "ML-DSA-44": 1312,
  "ML-DSA-65": 1952,
  "ML-DSA-87": 2592,
};

/**
 * Orchestrates passkey registration, sign-in, and management over app-owned
 * stores. Every passkey is discoverable, attestation is never requested, and
 * user verification is preferred and reported rather than required, so
 * security keys without a PIN still work as a second factor. Deciding what a
 * verified passkey is worth — a first factor, a second factor, whether it
 * satisfies your MFA policy — and minting the session are the app's job.
 *
 * @example Register, then sign in
 * ```ts
 * import {
 *   MemoryPasskeyChallengeStore,
 *   MemoryPasskeyStore,
 *   PasskeyService,
 * } from "@udibo/oauth2/identity/passkeys";
 *
 * const passkeys = new PasskeyService({
 *   store: new MemoryPasskeyStore(),
 *   challenges: new MemoryPasskeyChallengeStore(),
 * });
 * const relyingParty = {
 *   id: "login.example.com",
 *   name: "Example",
 *   origins: ["https://login.example.com"],
 * };
 * const user = { id: "user-1", name: "ada@example.com" };
 *
 * const registration = await passkeys.startRegistration({ relyingParty, user });
 * // keep registration.ceremonyId in an HttpOnly cookie; the browser runs
 * // navigator.credentials.create() with registration.options and posts back:
 * declare const createResponse: import("@udibo/oauth2/identity/passkeys").PasskeyRegistrationResponse;
 * await passkeys.finishRegistration({
 *   relyingParty,
 *   ceremonyId: registration.ceremonyId,
 *   userId: user.id,
 *   response: createResponse,
 * });
 *
 * const signIn = await passkeys.startAuthentication({ relyingParty });
 * declare const getResponse: import("@udibo/oauth2/identity/passkeys").PasskeyAuthenticationResponse;
 * const result = await passkeys.finishAuthentication({
 *   relyingParty,
 *   ceremonyId: signIn.ceremonyId,
 *   response: getResponse,
 * });
 * if (result.valid) {
 *   // run your MFA policy for result.userId, then start a session
 * }
 * ```
 */
export class PasskeyService {
  readonly #store: PasskeyStore;
  readonly #challenges: PasskeyChallengeStore;
  readonly #maxPasskeys: number;
  readonly #challengeTtlMs: number;
  readonly #clock: Clock;
  readonly #userVerification: PasskeyUserVerification;
  readonly #algorithms: readonly PasskeyAlgorithm[];
  readonly #algorithmIds: number[];
  #runtimeSupport?: Promise<PasskeyAlgorithm | undefined>;
  readonly #rateLimiter?: RateLimiter;
  readonly #enforce: boolean;
  readonly #onEvent?: IdentityEventHook;

  /**
   * Builds the service around app-owned stores.
   *
   * @throws {TypeError} when `maxPasskeysPerUser` or `challengeTtlMs` is not a
   * positive integer, `algorithms` is empty, repeats an algorithm, or names
   * one this service does not support, or `userVerification` is neither
   * `"preferred"` nor `"required"`, or `protectionMode` is neither
   * `"enforce"` nor `"log-only"`, so a miswired deploy fails at startup.
   */
  constructor(options: PasskeyServiceOptions) {
    const max = options.maxPasskeysPerUser ?? DEFAULT_MAX_PASSKEYS;
    const ttl = options.challengeTtlMs ?? DEFAULT_CHALLENGE_TTL_MS;
    if (!Number.isInteger(max) || max <= 0) {
      throw new TypeError("maxPasskeysPerUser must be a positive integer");
    }
    if (!Number.isInteger(ttl) || ttl <= 0) {
      throw new TypeError("challengeTtlMs must be a positive integer");
    }
    const userVerification = options.userVerification ?? "preferred";
    if (userVerification !== "preferred" && userVerification !== "required") {
      throw new TypeError('userVerification must be "preferred" or "required"');
    }
    this.#store = options.store;
    this.#challenges = options.challenges;
    this.#maxPasskeys = max;
    this.#challengeTtlMs = ttl;
    this.#clock = options.clock ?? systemClock;
    this.#userVerification = userVerification;
    this.#algorithms = validateAlgorithms(
      options.algorithms ?? DEFAULT_PASSKEY_ALGORITHMS,
    );
    this.#algorithmIds = this.#algorithms.map(
      (algorithm) => COSE_ALGORITHM_IDS[algorithm],
    );
    this.#rateLimiter = options.rateLimiter;
    this.#enforce = enforces(options.protectionMode, "PasskeyService");
    this.#onEvent = options.onEvent;
  }

  /** The most passkeys one user may register. */
  get maxPasskeysPerUser(): number {
    return this.#maxPasskeys;
  }

  /**
   * Begin adding a passkey to a signed-in account. The user's existing
   * passkeys under this relying party are excluded so an authenticator is not
   * registered twice. Call it only after confirming it is really the account
   * holder — a stolen session must not be able to add its own passkey.
   *
   * @throws {IdentityError} `passkey_limit_reached` when the user already
   * holds the maximum number of passkeys.
   * @throws {TypeError} when the user id is longer than 64 UTF-8 bytes, the
   * relying party lists no origins, an origin or top origin that breaks the
   * rules on {@link PasskeyRelyingParty}, or the runtime cannot verify a
   * configured ML-DSA algorithm.
   */
  async startRegistration(
    options: StartPasskeyRegistrationOptions,
  ): Promise<PasskeyCeremony<PasskeyRegistrationOptions>> {
    const { relyingParty, user } = options;
    assertRelyingParty(relyingParty);
    await this.#assertRuntimeSupportsAlgorithms();
    const userHandle = new TextEncoder().encode(user.id);
    if (
      userHandle.byteLength === 0 ||
      userHandle.byteLength > MAX_USER_HANDLE_BYTES
    ) {
      throw new TypeError("user.id must be 1 to 64 UTF-8 bytes");
    }
    const existing = await this.#store.listPasskeys(user.id);
    if (existing.length >= this.#maxPasskeys) {
      throw new IdentityError(
        "passkey_limit_reached",
        `a user may register at most ${this.#maxPasskeys} passkeys`,
      );
    }
    const passkeyOptions = await generateRegistrationOptions({
      rpID: relyingParty.id,
      rpName: relyingParty.name,
      userID: userHandle,
      userName: user.name,
      userDisplayName: user.displayName ?? user.name,
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      timeout: this.#challengeTtlMs,
      attestationType: "none",
      excludeCredentials: existing
        .filter((passkey) => passkey.rpId === relyingParty.id)
        .map((passkey) => ({
          id: passkey.credentialId,
          transports: passkey.transports,
        })),
      authenticatorSelection: {
        residentKey: "required",
        requireResidentKey: true,
        userVerification: this.#userVerification,
      },
      supportedAlgorithmIDs: this.#algorithmIds,
    });
    const ceremonyId = await this.#putChallenge({
      challenge: passkeyOptions.challenge,
      ceremony: "registration",
      rpId: relyingParty.id,
      userId: user.id,
    });
    return { ceremonyId, options: passkeyOptions };
  }

  /**
   * Verify the browser's response and store the new passkey. The challenge
   * is spent whatever the outcome. Attestation is never requested or relied
   * on: a statement the authenticator volunteers anyway is ignored, whatever
   * its format, so the attestation object only has to be well-formed CBOR.
   * The passkey is stored as unattested and no authenticator is preferred.
   *
   * @throws {TypeError} when the runtime cannot verify a configured ML-DSA
   * algorithm, or the relying party lists an origin or top origin that
   * breaks the rules on {@link PasskeyRelyingParty}; the challenge is left
   * unspent.
   */
  async finishRegistration(
    options: FinishPasskeyRegistrationOptions,
  ): Promise<PasskeyRegistration> {
    const { relyingParty, userId } = options;
    assertRelyingParty(relyingParty);
    await this.#assertRuntimeSupportsAlgorithms();
    const challenge = await this.#takeChallenge(options.ceremonyId);
    if (!challenge) {
      return await this.#registrationFailed(userId, "expired_challenge");
    }
    if (
      challenge.ceremony !== "registration" ||
      challenge.rpId !== relyingParty.id ||
      challenge.userId !== userId
    ) {
      return await this.#registrationFailed(userId, "invalid");
    }
    if (!crossOriginAllowed(options.response, relyingParty)) {
      return await this.#registrationFailed(userId, "invalid");
    }
    let verified;
    try {
      verified = await verifyRegistrationResponse({
        response: withoutAttestationStatement(options.response),
        expectedChallenge: challenge.challenge,
        expectedOrigin: allowedOrigins(relyingParty),
        expectedRPID: relyingParty.id,
        requireUserPresence: true,
        requireUserVerification: this.#userVerification === "required",
        supportedAlgorithmIDs: this.#algorithmIds,
      });
    } catch {
      return await this.#registrationFailed(userId, "invalid");
    }
    if (!verified.verified) {
      return await this.#registrationFailed(userId, "invalid");
    }
    const info = verified.registrationInfo;
    if (!keyMatchesItsAlgorithm(info.credential.publicKey, this.#algorithms)) {
      return await this.#registrationFailed(userId, "invalid");
    }
    const passkey: Passkey = {
      credentialId: info.credential.id,
      userId,
      rpId: relyingParty.id,
      publicKey: new Uint8Array(info.credential.publicKey),
      signCount: info.credential.counter,
      transports: [...(info.credential.transports ?? [])],
      aaguid: info.aaguid,
      multiDevice: info.credentialDeviceType === "multiDevice",
      backedUp: info.credentialBackedUp,
      name: normalizeName(options.name),
      createdAt: new Date(this.#clock.now()),
      lastUsedAt: null,
    };
    const added = await this.#store.addPasskey(passkey, this.#maxPasskeys);
    if (added !== "added") {
      return await this.#registrationFailed(userId, added);
    }
    await this.#emit({
      type: "passkey.registered",
      userId,
      credentialId: passkey.credentialId,
      multiDevice: passkey.multiDevice,
    });
    return { registered: true, passkey, userVerified: info.userVerified };
  }

  /**
   * Begin a passkey sign-in. Without `userId` the browser offers every
   * passkey it holds for this relying party (the account is learned from the
   * response); with it, only that user's passkeys are allowed.
   *
   * @throws {IdentityError} `passkey_not_registered` when `userId` is given
   * and the user has no passkey under this relying party.
   * @throws {TypeError} when the relying party lists no origins, or an
   * origin or top origin that breaks the rules on {@link PasskeyRelyingParty}.
   */
  async startAuthentication(
    options: StartPasskeyAuthenticationOptions,
  ): Promise<PasskeyCeremony<PasskeyAuthenticationOptions>> {
    const { relyingParty, userId } = options;
    assertRelyingParty(relyingParty);
    let allowCredentials: { id: string; transports: string[] }[] | undefined;
    if (userId !== undefined) {
      const passkeys = await this.#store.listPasskeys(userId, relyingParty.id);
      if (passkeys.length === 0) {
        throw new IdentityError(
          "passkey_not_registered",
          "the user has no passkey for this relying party",
        );
      }
      allowCredentials = passkeys.map((passkey) => ({
        id: passkey.credentialId,
        transports: passkey.transports,
      }));
    }
    const passkeyOptions = await generateAuthenticationOptions({
      rpID: relyingParty.id,
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      timeout: this.#challengeTtlMs,
      userVerification: this.#userVerification,
      ...(allowCredentials ? { allowCredentials } : {}),
    });
    const ceremonyId = await this.#putChallenge({
      challenge: passkeyOptions.challenge,
      ceremony: "authentication",
      rpId: relyingParty.id,
      ...(userId !== undefined ? { userId } : {}),
    });
    return { ceremonyId, options: passkeyOptions };
  }

  /**
   * Verify a sign-in response. The challenge is spent whatever the outcome;
   * on success the passkey's sign count and last-used time are recorded and
   * the rate-limit window resets. This never starts a session — apply your
   * account checks and MFA policy to `userId` first.
   *
   * @throws {IdentityError} `rate_limited` when a `rateLimiter` is configured,
   * `protectionMode` is `"enforce"`, and the limit is hit.
   * @throws {TypeError} when the relying party lists no origins, or an
   * origin or top origin that breaks the rules on {@link PasskeyRelyingParty};
   * the challenge is left unspent.
   */
  async finishAuthentication(
    options: FinishPasskeyAuthenticationOptions,
  ): Promise<PasskeyVerification> {
    const { relyingParty, response } = options;
    assertRelyingParty(relyingParty);
    const challenge = await this.#takeChallenge(options.ceremonyId);
    const credentialId = credentialIdOf(response);
    const expectedUserId = options.userId;
    const boundUserId = challenge?.userId;
    const throttledUserId = expectedUserId ?? boundUserId;
    const rateKey =
      throttledUserId !== undefined
        ? `passkey:verify:${throttledUserId}`
        : options.rateLimitKey !== undefined
          ? `passkey:verify:anonymous:${options.rateLimitKey}`
          : undefined;
    if (rateKey !== undefined) {
      await this.#throttle(rateKey, throttledUserId, credentialId);
    }
    if (!challenge) {
      return await this.#verifyFailed(
        "expired_challenge",
        credentialId,
        expectedUserId,
      );
    }
    if (
      challenge.ceremony !== "authentication" ||
      challenge.rpId !== relyingParty.id ||
      (expectedUserId !== undefined && boundUserId !== expectedUserId)
    ) {
      return await this.#verifyFailed("invalid", credentialId, throttledUserId);
    }
    const passkey = credentialId
      ? await this.#store.findPasskey(credentialId)
      : undefined;
    if (!passkey || passkey.rpId !== relyingParty.id) {
      return await this.#verifyFailed(
        "unknown_passkey",
        credentialId,
        boundUserId,
      );
    }
    if (
      (boundUserId !== undefined && passkey.userId !== boundUserId) ||
      !userHandleMatches(response.response?.userHandle, passkey.userId)
    ) {
      return await this.#verifyFailed(
        "invalid",
        credentialId,
        boundUserId ?? passkey.userId,
      );
    }
    if (
      !crossOriginAllowed(response, relyingParty) ||
      !rsaKeySizeAllowed(passkey.publicKey) ||
      !signatureEncodingAllowed(response, passkey.publicKey)
    ) {
      return await this.#verifyFailed("invalid", credentialId, passkey.userId);
    }
    let verified;
    try {
      verified = await verifyAuthenticationResponse({
        response,
        expectedChallenge: challenge.challenge,
        expectedOrigin: allowedOrigins(relyingParty),
        ...(relyingParty.topOrigins?.length
          ? { expectedTopOrigin: [...relyingParty.topOrigins] }
          : {}),
        expectedRPID: relyingParty.id,
        credential: {
          id: passkey.credentialId,
          publicKey: new Uint8Array(passkey.publicKey),
          counter: 0,
          transports: passkey.transports,
        },
        requireUserVerification: this.#userVerification === "required",
      });
    } catch {
      return await this.#verifyFailed("invalid", credentialId, passkey.userId);
    }
    if (!verified.verified) {
      return await this.#verifyFailed("invalid", credentialId, passkey.userId);
    }
    const info = verified.authenticationInfo;
    if ((info.credentialDeviceType === "multiDevice") !== passkey.multiDevice) {
      return await this.#verifyFailed("invalid", credentialId, passkey.userId);
    }
    if (
      (info.newCounter > 0 || passkey.signCount > 0) &&
      info.newCounter <= passkey.signCount
    ) {
      return await this.#verifyFailed(
        "sign_count",
        credentialId,
        passkey.userId,
      );
    }
    const usedAt = new Date(this.#clock.now());
    const recorded = await this.#store.recordUse(credentialId, {
      previousSignCount: passkey.signCount,
      signCount: info.newCounter,
      backedUp: info.credentialBackedUp,
      usedAt,
    });
    if (!recorded) {
      return await this.#verifyFailed("replayed", credentialId, passkey.userId);
    }
    if (rateKey !== undefined) await this.#resetThrottle(rateKey);
    await this.#emit({
      type: "passkey.verify.succeeded",
      userId: passkey.userId,
      credentialId,
      userVerified: info.userVerified,
    });
    return {
      valid: true,
      userId: passkey.userId,
      userVerified: info.userVerified,
      passkey: {
        ...passkey,
        signCount: info.newCounter,
        backedUp: info.credentialBackedUp,
        lastUsedAt: usedAt,
      },
    };
  }

  /** The user's passkeys, oldest first; only those under `rpId` when given. */
  listPasskeys(userId: string, rpId?: string): Promise<Passkey[]> {
    return this.#store.listPasskeys(userId, rpId);
  }

  /**
   * Rename one of the user's passkeys. The name is trimmed and capped at 64
   * characters; an empty name becomes `"Passkey"`. Returns `false` when the
   * passkey is not the user's.
   */
  async renamePasskey(
    userId: string,
    credentialId: string,
    name: string,
  ): Promise<boolean> {
    const renamed = await this.#store.renamePasskey(
      userId,
      credentialId,
      normalizeName(name),
    );
    if (renamed) {
      await this.#emit({ type: "passkey.renamed", userId, credentialId });
    }
    return renamed;
  }

  /**
   * Remove one of the user's passkeys. Returns `false` when it is not theirs.
   * Gate the route behind a fresh confirmation, and refuse it yourself when it
   * would leave the account with no way to sign in — only the app knows
   * which other methods are usable.
   */
  async removePasskey(userId: string, credentialId: string): Promise<boolean> {
    const removed = await this.#store.removePasskey(userId, credentialId);
    if (removed) {
      await this.#emit({ type: "passkey.removed", userId, credentialId });
    }
    return removed;
  }

  async #assertRuntimeSupportsAlgorithms(): Promise<void> {
    this.#runtimeSupport ??= firstUnverifiableAlgorithm(this.#algorithms);
    const unsupported = await this.#runtimeSupport;
    if (unsupported !== undefined) {
      this.#runtimeSupport = undefined;
      throw new TypeError(
        `passkey algorithm ${unsupported} needs a runtime whose WebCrypto ` +
          "implements ML-DSA, such as Node 24.7 or later",
      );
    }
  }

  async #putChallenge(
    challenge: Omit<PasskeyChallenge, "expiresAtMs">,
  ): Promise<string> {
    const ceremonyId = randomToken(32);
    await this.#challenges.put(ceremonyId, {
      ...challenge,
      expiresAtMs: this.#clock.now() + this.#challengeTtlMs,
    });
    return ceremonyId;
  }

  async #takeChallenge(
    ceremonyId: string,
  ): Promise<PasskeyChallenge | undefined> {
    if (typeof ceremonyId !== "string" || ceremonyId === "") return undefined;
    const challenge = await this.#challenges.take(ceremonyId);
    if (challenge) rejectLegacyTime(challenge, "expiresAt", "Ms");
    if (challenge && !Number.isFinite(challenge.expiresAtMs))
      throw new TypeError("Expected finite expiresAtMs");
    if (!challenge || challenge.expiresAtMs <= this.#clock.now())
      return undefined;
    return challenge;
  }

  async #registrationFailed(
    userId: string,
    reason: PasskeyRegistrationFailureReason,
  ): Promise<PasskeyRegistration> {
    await this.#emit({ type: "passkey.registration.failed", userId, reason });
    return { registered: false, reason };
  }

  async #verifyFailed(
    reason: PasskeyVerifyFailureReason,
    credentialId: string,
    userId?: string,
  ): Promise<PasskeyVerification> {
    await this.#emit({
      type: "passkey.verify.failed",
      reason,
      ...(credentialId ? { credentialId } : {}),
      ...(userId !== undefined ? { userId } : {}),
    });
    return { valid: false, reason };
  }

  #throttle(
    key: string,
    userId: string | undefined,
    credentialId: string,
  ): Promise<void> {
    return enforceRateLimit({
      rateLimiter: this.#rateLimiter,
      key,
      message: "too many passkey attempts",
      enforce: this.#enforce,
      event: {
        type: "passkey.verify.rate_limited",
        ...(userId !== undefined ? { userId } : {}),
        ...(credentialId ? { credentialId } : {}),
      },
      emit: (event) => this.#emit(event),
    });
  }

  async #resetThrottle(key: string): Promise<void> {
    try {
      await this.#rateLimiter?.reset(key);
    } catch (error) {
      console.error(
        "[@udibo/oauth2] passkey rate-limit reset failed; the window stays " +
          "filled until it lapses:",
        error instanceof Error ? error.message : error,
      );
    }
  }

  #emit(event: IdentityEvent): Promise<void> {
    return dispatchIdentityEvent(this.#onEvent, "passkeys", event);
  }
}

const COSE_KEY_TYPE = 1;
const COSE_KEY_ALGORITHM = 3;
const COSE_KEY_CURVE_OR_PUBLIC = -1;

function withoutAttestationStatement(
  response: RegistrationResponseJSON,
): RegistrationResponseJSON {
  const bytes = isoBase64URL.toBuffer(response.response.attestationObject);
  if (cborItemEnd(bytes, 0, 0) !== bytes.length) {
    throw new TypeError("malformed attestation object");
  }
  const attestation = isoCBOR.decodeFirst<unknown>(bytes);
  if (
    !(attestation instanceof Map) ||
    typeof attestation.get("fmt") !== "string" ||
    !(attestation.get("attStmt") instanceof Map) ||
    !(attestation.get("authData") instanceof Uint8Array)
  ) {
    throw new TypeError("malformed attestation object");
  }
  if (
    attestation.get("fmt") === "none" &&
    attestation.get("attStmt").size === 0
  ) {
    return response;
  }
  const unattested = new Map<string, unknown>([
    ["fmt", "none"],
    ["attStmt", new Map()],
    ["authData", attestation.get("authData")],
  ]);
  return {
    ...response,
    response: {
      ...response.response,
      attestationObject: isoBase64URL.fromBuffer(
        isoCBOR.encode(unattested as never),
      ),
    },
  };
}

function keyMatchesItsAlgorithm(
  publicKey: Uint8Array,
  allowed: readonly PasskeyAlgorithm[],
): boolean {
  const key = decodeCredentialPublicKey(new Uint8Array(publicKey)) as Map<
    number,
    unknown
  >;
  const declared = key.get(COSE_KEY_ALGORITHM);
  const algorithm = allowed.find(
    (candidate) => COSE_ALGORITHM_IDS[candidate] === declared,
  );
  if (algorithm === undefined) return false;
  const keyType = key.get(COSE_KEY_TYPE);
  const curveOrPublic = key.get(COSE_KEY_CURVE_OR_PUBLIC);
  switch (algorithm) {
    case "EdDSA":
      return keyType === 1 && curveOrPublic === 6;
    case "ES256":
      return keyType === 2 && curveOrPublic === 1;
    case "RS256":
      return (
        keyType === 3 &&
        curveOrPublic instanceof Uint8Array &&
        bitLength(curveOrPublic) >= RSA_MIN_BITS &&
        bitLength(curveOrPublic) <= RSA_MAX_BITS
      );
    case "ML-DSA-44":
    case "ML-DSA-65":
    case "ML-DSA-87":
      return (
        keyType === 7 &&
        curveOrPublic instanceof Uint8Array &&
        curveOrPublic.byteLength === ML_DSA_PUBLIC_KEY_BYTES[algorithm]
      );
  }
}

const RSA_MIN_BITS = 2048;
const RSA_MAX_BITS = 8192;

function bitLength(bytes: Uint8Array): number {
  const start = bytes.findIndex((byte) => byte !== 0);
  if (start === -1) return 0;
  return (bytes.length - start - 1) * 8 + (32 - Math.clz32(bytes[start]!));
}

function rsaKeySizeAllowed(publicKey: Uint8Array): boolean {
  let key: Map<number, unknown>;
  try {
    key = decodeCredentialPublicKey(new Uint8Array(publicKey)) as Map<
      number,
      unknown
    >;
  } catch {
    return true;
  }
  if (key.get(COSE_KEY_TYPE) !== 3) return true;
  const modulus = key.get(COSE_KEY_CURVE_OR_PUBLIC);
  return (
    modulus instanceof Uint8Array &&
    bitLength(modulus) >= RSA_MIN_BITS &&
    bitLength(modulus) <= RSA_MAX_BITS
  );
}

function crossOriginAllowed(
  response: { response?: { clientDataJSON?: unknown } },
  relyingParty: PasskeyRelyingParty,
): boolean {
  const encoded = response?.response?.clientDataJSON;
  if (typeof encoded !== "string") return false;
  let clientData: unknown;
  try {
    clientData = parseClientData(isoBase64URL.toBuffer(encoded));
  } catch {
    return false;
  }
  if (typeof clientData !== "object" || clientData === null) return false;
  const { crossOrigin, topOrigin } = clientData as {
    crossOrigin?: unknown;
    topOrigin?: unknown;
  };
  if (!crossOrigin && !topOrigin) return true;
  return (
    Boolean(crossOrigin) &&
    typeof topOrigin === "string" &&
    (relyingParty.topOrigins ?? []).includes(topOrigin)
  );
}

const MAX_NESTING = 16;

/**
 * Where the CBOR item at `start` ends, or -1 when it uses an indefinite
 * length or a tag, nests deeper than 16, or runs past the input. Shortest
 * form is not required.
 */
function cborItemEnd(bytes: Uint8Array, start: number, depth: number): number {
  if (depth > MAX_NESTING || start >= bytes.length) return -1;
  const major = bytes[start]! >> 5;
  const info = bytes[start]! & 31;
  let offset = start + 1;
  let value = 0;
  if (info < 24) {
    value = info;
  } else if (info <= 27) {
    const size = 1 << (info - 24);
    if (offset + size > bytes.length) return -1;
    for (let i = 0; i < size; i++) value = value * 256 + bytes[offset + i]!;
    offset += size;
  } else {
    return -1;
  }
  switch (major) {
    case 0:
    case 1:
    case 7:
      return offset;
    case 2:
    case 3:
      return value > bytes.length - offset ? -1 : offset + value;
    case 4:
    case 5: {
      const items = major === 5 ? value * 2 : value;
      if (items > bytes.length - offset) return -1;
      for (let i = 0; i < items; i++) {
        offset = cborItemEnd(bytes, offset, depth + 1);
        if (offset < 0) return -1;
      }
      return offset;
    }
    default:
      return -1;
  }
}

const LONE_SURROGATE =
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/**
 * Parses clientDataJSON as strictly as every port does: UTF-8 without a
 * byte-order mark, no object naming a member twice and no string escaping a
 * lone surrogate, so no two parsers can read different client data.
 */
function parseClientData(bytes: Uint8Array): unknown {
  const text = new TextDecoder("utf-8", {
    fatal: true,
    ignoreBOM: true,
  }).decode(bytes);
  if (text.startsWith("\uFEFF")) throw new TypeError("byte-order mark");
  const parsed: unknown = JSON.parse(text);
  let at = 0;
  const space = () => {
    while (/[ \t\n\r]/.test(text[at] ?? "")) at++;
  };
  const string = (): string => {
    const start = at;
    at++;
    while (text[at] !== '"') at += text[at] === "\\" ? 2 : 1;
    at++;
    const parsed = JSON.parse(text.slice(start, at)) as string;
    if (LONE_SURROGATE.test(parsed)) throw new TypeError("lone surrogate");
    return parsed;
  };
  const value = (): void => {
    space();
    const open = text[at];
    if (open === '"') {
      string();
    } else if (open === "{" || open === "[") {
      at++;
      const names = new Set<string>();
      space();
      while (text[at] !== (open === "{" ? "}" : "]")) {
        if (open === "{") {
          space();
          const name = string();
          if (names.has(name)) throw new TypeError("duplicate member");
          names.add(name);
          space();
          at++;
        }
        value();
        space();
        if (text[at] === ",") at++;
      }
      at++;
    } else {
      while (at < text.length && !/[,\]} \t\n\r]/.test(text[at]!)) at++;
    }
  };
  value();
  return parsed;
}

/**
 * Whether an ES256 assertion's signature is strict DER (short-form lengths,
 * minimal positive integers, nothing after the sequence). Other key types
 * pass.
 */
function signatureEncodingAllowed(
  response: PasskeyAuthenticationResponse,
  publicKey: Uint8Array,
): boolean {
  let key: Map<number, unknown>;
  try {
    key = decodeCredentialPublicKey(new Uint8Array(publicKey)) as Map<
      number,
      unknown
    >;
  } catch {
    return true;
  }
  if (key.get(COSE_KEY_TYPE) !== 2) return true;
  const encoded = response?.response?.signature;
  if (typeof encoded !== "string") return false;
  let der: Uint8Array;
  try {
    der = isoBase64URL.toBuffer(encoded);
  } catch {
    return false;
  }
  if (der[0] !== 0x30 || der[1]! >= 0x80 || der[1] !== der.length - 2) {
    return false;
  }
  let at = 2;
  for (let i = 0; i < 2; i++) {
    const length = der[at + 1] ?? 0;
    if (der[at] !== 0x02 || length === 0 || length > 33) return false;
    const first = der[at + 2] ?? 0;
    const second = der[at + 3] ?? 0;
    if (first & 0x80) return false;
    if (first === 0 && length > 1 && !(second & 0x80)) return false;
    at += 2 + length;
  }
  return at === der.length;
}

function validateAlgorithms(
  algorithms: readonly PasskeyAlgorithm[],
): readonly PasskeyAlgorithm[] {
  if (!Array.isArray(algorithms) || algorithms.length === 0) {
    throw new TypeError("algorithms must list at least one passkey algorithm");
  }
  const seen = new Set<PasskeyAlgorithm>();
  for (const algorithm of algorithms) {
    if (!Object.hasOwn(COSE_ALGORITHM_IDS, algorithm)) {
      throw new TypeError(
        `unsupported passkey algorithm: ${String(algorithm)}`,
      );
    }
    if (seen.has(algorithm)) {
      throw new TypeError(`passkey algorithm listed twice: ${algorithm}`);
    }
    seen.add(algorithm);
  }
  return Object.freeze([...algorithms]);
}

async function firstUnverifiableAlgorithm(
  algorithms: readonly PasskeyAlgorithm[],
): Promise<PasskeyAlgorithm | undefined> {
  for (const algorithm of algorithms) {
    const publicKeyBytes = ML_DSA_PUBLIC_KEY_BYTES[algorithm];
    if (publicKeyBytes === undefined) continue;
    try {
      await crypto.subtle.importKey(
        "jwk",
        {
          kty: "AKP",
          alg: algorithm,
          pub: base64urlEncode(new Uint8Array(publicKeyBytes)),
          ext: false,
        } as JsonWebKey,
        { name: algorithm },
        false,
        ["verify"],
      );
    } catch {
      return algorithm;
    }
  }
  return undefined;
}

function assertRelyingParty(relyingParty: PasskeyRelyingParty): void {
  if (!relyingParty.id || relyingParty.origins.length === 0) {
    throw new TypeError("relyingParty needs an id and at least one origin");
  }
  for (const origin of relyingParty.origins) {
    if (!isRelyingPartyOrigin(origin, relyingParty.id)) {
      throw new TypeError(
        `relyingParty.origins must hold serialised https origins (or http on localhost or *.localhost) on the RP ID or a subdomain of it: ${origin}`,
      );
    }
  }
  for (const origin of relyingParty.relatedOrigins ?? []) {
    if (!isSecureOrigin(origin)) {
      throw new TypeError(
        `relyingParty.relatedOrigins must hold serialised https origins (or http on localhost or *.localhost): ${origin}`,
      );
    }
  }
  assertTopOrigins(relyingParty);
}

function allowedOrigins(relyingParty: PasskeyRelyingParty): string[] {
  return [...relyingParty.origins, ...(relyingParty.relatedOrigins ?? [])];
}

function isRelyingPartyOrigin(origin: unknown, rpId: string): boolean {
  if (!isSecureOrigin(origin)) return false;
  const host = new URL(origin as string).hostname;
  const id = rpId.toLowerCase();
  return host === id || host.endsWith(`.${id}`);
}

function isSecureOrigin(origin: unknown): boolean {
  if (!isSerialisedOrigin(origin)) return false;
  const url = new URL(origin as string);
  return url.protocol === "https:" || isLocalhostName(url.hostname);
}

function isLocalhostName(host: string): boolean {
  return host === "localhost" || host.endsWith(".localhost");
}

function assertTopOrigins(relyingParty: PasskeyRelyingParty): void {
  for (const origin of relyingParty.topOrigins ?? []) {
    if (!isSerialisedOrigin(origin)) {
      throw new TypeError(
        `relyingParty.topOrigins must hold serialised origins such as https://app.example.net: ${origin}`,
      );
    }
  }
}

function isSerialisedOrigin(origin: unknown): boolean {
  if (typeof origin !== "string" || !URL.canParse(origin)) return false;
  const url = new URL(origin);
  return (
    (url.protocol === "https:" || url.protocol === "http:") &&
    url.origin === origin
  );
}

function normalizeName(name: string | undefined): string {
  const trimmed = [...(name ?? "").trim()].slice(0, MAX_NAME_LENGTH).join("");
  return trimmed === "" ? "Passkey" : trimmed;
}

const MAX_CREDENTIAL_ID_LENGTH = 1366;
const BASE64URL = /^[A-Za-z0-9_-]+$/;

function credentialIdOf(response: PasskeyAuthenticationResponse): string {
  const id: unknown = response?.id;
  return typeof id === "string" &&
    id.length <= MAX_CREDENTIAL_ID_LENGTH &&
    BASE64URL.test(id)
    ? id
    : "";
}

function userHandleMatches(
  userHandle: string | undefined,
  userId: string,
): boolean {
  if (userHandle === undefined || userHandle === "") return true;
  return userHandle === base64urlEncode(new TextEncoder().encode(userId));
}

/**
 * In-memory {@link PasskeyStore} for development and tests. State is lost on
 * restart.
 */
export class MemoryPasskeyStore implements PasskeyStore {
  #passkeys = new Map<string, Passkey>();

  /** The user's passkeys, oldest first. */
  listPasskeys(userId: string, rpId?: string): Promise<Passkey[]> {
    return Promise.resolve(
      [...this.#passkeys.values()]
        .filter(
          (passkey) =>
            passkey.userId === userId &&
            (rpId === undefined || passkey.rpId === rpId),
        )
        .map(copyPasskey),
    );
  }

  /** The passkey with this credential id, or `undefined`. */
  findPasskey(credentialId: string): Promise<Passkey | undefined> {
    const passkey = this.#passkeys.get(credentialId);
    return Promise.resolve(passkey ? copyPasskey(passkey) : undefined);
  }

  /** Insert unless duplicate or over the per-user limit. */
  addPasskey(passkey: Passkey, limit: number): Promise<PasskeyAddResult> {
    if (this.#passkeys.has(passkey.credentialId)) {
      return Promise.resolve("duplicate");
    }
    const held = [...this.#passkeys.values()].filter(
      (existing) => existing.userId === passkey.userId,
    ).length;
    if (held >= limit) return Promise.resolve("limit_reached");
    this.#passkeys.set(passkey.credentialId, copyPasskey(passkey));
    return Promise.resolve("added");
  }

  /** Record a use while the sign count still matches. */
  recordUse(credentialId: string, use: PasskeyUse): Promise<boolean> {
    const passkey = this.#passkeys.get(credentialId);
    if (!passkey || passkey.signCount !== use.previousSignCount) {
      return Promise.resolve(false);
    }
    passkey.signCount = use.signCount;
    passkey.backedUp = use.backedUp;
    passkey.lastUsedAt = use.usedAt;
    return Promise.resolve(true);
  }

  /** Rename one of the user's passkeys. */
  renamePasskey(
    userId: string,
    credentialId: string,
    name: string,
  ): Promise<boolean> {
    const passkey = this.#passkeys.get(credentialId);
    if (passkey?.userId !== userId) return Promise.resolve(false);
    passkey.name = name;
    return Promise.resolve(true);
  }

  /** Delete one of the user's passkeys. */
  removePasskey(userId: string, credentialId: string): Promise<boolean> {
    if (this.#passkeys.get(credentialId)?.userId !== userId) {
      return Promise.resolve(false);
    }
    this.#passkeys.delete(credentialId);
    return Promise.resolve(true);
  }
}

/**
 * In-memory {@link PasskeyChallengeStore} for development and tests. Expired
 * entries are dropped as new ones arrive.
 */
export class MemoryPasskeyChallengeStore implements PasskeyChallengeStore {
  #challenges = new Map<string, PasskeyChallenge>();
  #clock: Clock;

  /** `clock` decides when stored challenges expire. Defaults to {@linkcode systemClock}. */
  constructor(options: { clock?: Clock } = {}) {
    this.#clock = options.clock ?? systemClock;
  }

  /** Store a challenge. */
  put(ceremonyId: string, challenge: PasskeyChallenge): Promise<void> {
    const now = this.#clock.now();
    for (const [id, stored] of this.#challenges) {
      if (stored.expiresAtMs <= now) this.#challenges.delete(id);
    }
    this.#challenges.set(ceremonyId, { ...challenge });
    return Promise.resolve();
  }

  /** Remove and return a challenge. */
  take(ceremonyId: string): Promise<PasskeyChallenge | undefined> {
    const challenge = this.#challenges.get(ceremonyId);
    this.#challenges.delete(ceremonyId);
    return Promise.resolve(challenge);
  }
}

function copyPasskey(passkey: Passkey): Passkey {
  return {
    ...passkey,
    publicKey: new Uint8Array(passkey.publicKey),
    transports: [...passkey.transports],
  };
}
