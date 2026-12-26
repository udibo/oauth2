/**
 * The TypeScript identity harness for the language-neutral conformance suite,
 * behind the identity control API `conformance/HARNESS.md` defines. Run it with
 * `node conformance/identity-harness.ts`; it prints `Listening on <url>`.
 *
 * The adapter only renames and serialises: every op calls the public export
 * `conformance/identity-ops.yaml` names, with no defaults, retries or error
 * conversion beyond answering a non-identity error as `unexpected`.
 *
 * @module
 */
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";

import {
  type CodeDeliveryMessage,
  DefaultAccountLockout,
  DefaultRateLimiter,
  type DeliveryHooks,
  type DeliveryMessage,
  IdentityError,
  type IdentityEvent,
  identityErrorStatus,
  IdentityService,
  type IdentityServiceOptions,
  type IdentityUserStore,
  type LockoutRecord,
  type LockoutStore,
  MemoryLockoutStore,
  MemoryRateLimitStore,
  type PasswordCredential,
  PasswordIdentityService,
  type RateLimitStore,
  MemoryOtpStore,
  MemoryTokenFlowStore,
  type OtpStore,
  TokenFlowService,
  type TokenFlowStore,
} from "../src/identity/mod.ts";
import {
  MemoryMfaStore,
  MfaService,
  type MfaServiceOptions,
  type MfaStore,
} from "../src/identity/mfa/mod.ts";
import {
  PasswordNotCheckedError,
  pbkdf2Verifier,
} from "../src/identity/migration.ts";
import {
  ExternalAuthError,
  ExternalAuthFlow,
  type ExternalProvider,
  oauth2Provider,
  type OAuth2ProfileMapping,
  oidcProvider,
  restoreExternalAuthTransient,
  storedExternalAuthTransient,
  discordProvider,
  githubProvider,
  appleProvider,
  googleProvider,
  microsoftProvider,
} from "../src/identity/external/mod.ts";
import {
  MemoryPasskeyChallengeStore,
  MemoryPasskeyStore,
  type Passkey,
  type PasskeyAlgorithm,
  type PasskeyAuthenticationResponse,
  type PasskeyChallengeStore,
  type PasskeyRegistrationResponse,
  type PasskeyRelyingParty,
  PasskeyService,
  type PasskeyServiceOptions,
  type PasskeyStore,
} from "../src/identity/passkeys/mod.ts";
import { ManualClock } from "../src/testing/clock.ts";

const START_MS = 1_000_000_000_000;
const UNBOUNDED = "unbounded";

interface Step {
  call?: string;
  args?: Record<string, unknown>;
  clock?: ClockBody;
}

interface ClockBody {
  set_ms?: number;
  advance_ms?: number;
}

interface Fault {
  optional?: boolean;
  plain?: boolean;
  error?: string;
  refuse?: boolean;
  after?: number;
  times?: number;
  before?: Step[];
}

interface Resolver {
  returns?: string;
  password?: string;
  login?: string;
}

const RESOLVER_RETURNS = ["create", "none", "fail", "not_checked", "existing"];

interface Limit {
  limit?: number;
  window_ms?: number | typeof UNBOUNDED;
}

interface Configuration {
  password?: { iterations?: number } | null;
  lockout?: {
    max_attempts?: number;
    lock_duration_ms?: number | typeof UNBOUNDED;
    store?: {
      ttl_ms?: number | typeof UNBOUNDED;
      max_entries?: number | typeof UNBOUNDED;
    };
  };
  rate_limit?: Limit;
  rate_limits?: { default?: Limit; sign_in?: Limit };
  log_only?: boolean;
  failed_sign_in_floor_ms?: number;
  resolver?: Resolver;
  legacy?: { id?: string };
  mfa?: {
    recovery_code_count?: number;
    totp?: { algorithm?: string; digits?: number; period_ms?: number };
    rate_limit?: Limit;
    log_only?: boolean;
  };
  mail?: {
    codes?: { digits?: number; ttl_ms?: number; max_attempts?: number };
  };
  external?: External;
  passkeys?: Passkeys;
  faults?: Record<string, Fault>;
}

/** One relying party and the passkey service's settings. */
interface Passkeys {
  rp_id: string;
  rp_name: string;
  origins: string[];
  top_origins?: string[];
  related_origins?: string[];
  user_verification?: "preferred" | "required";
  max_passkeys_per_user?: number;
  challenge_ttl_ms?: number;
  algorithms?: string[];
  rate_limit?: Limit;
  log_only?: boolean;
}

/** One external provider and client, reached only through fake upstreams. */
interface External {
  provider: string;
  issuer?: string;
  client_id: string;
  client_secret?: string;
  scopes?: string[];
  max_transient_age_ms?: number;
  authorization_endpoint?: string;
  token_endpoint?: string;
  userinfo_endpoint?: string | null;
  require_iss?: boolean;
  uses_pkce?: boolean;
  scope_separator?: string;
  authorization_params?: Record<string, string>;
  audience?: string;
  azp?: "conditional" | "ignore";
  team_id?: string;
  key_id?: string;
  private_key?: string;
  /** Each faked `https` host and the plain-HTTP fake upstream standing in for it. */
  upstream: Record<string, string>;
}

const CONFIG_KEYS: Record<string, readonly string[]> = {
  "": [
    "password",
    "lockout",
    "rate_limit",
    "rate_limits",
    "log_only",
    "failed_sign_in_floor_ms",
    "resolver",
    "legacy",
    "mfa",
    "mail",
    "external",
    "passkeys",
    "faults",
  ],
  passkeys: [
    "rp_id",
    "rp_name",
    "origins",
    "top_origins",
    "related_origins",
    "user_verification",
    "max_passkeys_per_user",
    "challenge_ttl_ms",
    "algorithms",
    "rate_limit",
    "log_only",
  ],
  "passkeys.rate_limit": ["limit", "window_ms"],
  external: [
    "provider",
    "issuer",
    "client_id",
    "client_secret",
    "scopes",
    "max_transient_age_ms",
    "authorization_endpoint",
    "token_endpoint",
    "userinfo_endpoint",
    "require_iss",
    "uses_pkce",
    "scope_separator",
    "authorization_params",
    "audience",
    "azp",
    "team_id",
    "key_id",
    "private_key",
    "upstream",
  ],
  mail: ["codes"],
  "mail.codes": ["digits", "ttl_ms", "max_attempts"],
  resolver: ["returns", "password", "login"],
  legacy: ["id"],
  password: ["iterations"],
  lockout: ["max_attempts", "lock_duration_ms", "store"],
  "lockout.store": ["ttl_ms", "max_entries"],
  rate_limit: ["limit", "window_ms"],
  rate_limits: ["default", "sign_in"],
  "rate_limits.default": ["limit", "window_ms"],
  "rate_limits.sign_in": ["limit", "window_ms"],
  mfa: ["recovery_code_count", "totp", "rate_limit", "log_only"],
  "mfa.totp": ["algorithm", "digits", "period_ms"],
  "mfa.rate_limit": ["limit", "window_ms"],
};

function unknownKey(
  value: Record<string, unknown>,
  path = "",
): string | undefined {
  const allowed = CONFIG_KEYS[path];
  if (!allowed) return undefined;
  for (const [key, inner] of Object.entries(value)) {
    if (!allowed.includes(key)) return `${path ? `${path}.` : ""}${key}`;
    if (inner && typeof inner === "object" && !Array.isArray(inner)) {
      const deeper = unknownKey(
        inner as Record<string, unknown>,
        path ? `${path}.${key}` : key,
      );
      if (deeper) return deeper;
    }
  }
  return undefined;
}

const toMs = (
  value: number | typeof UNBOUNDED | undefined,
): number | undefined => (value === UNBOUNDED ? Infinity : value);

interface Answer {
  op?: string;
  waited_ms?: number;
  ok?: unknown;
  error?: Record<string, unknown>;
  events?: Record<string, unknown>[];
  outbox?: Record<string, unknown>[];
  before_answers?: Answer[];
  unmapped?: string[];
  redirects_followed?: string[];
  now_ms?: number;
}

type HarnessUser = { id: string; login: string; email: string };

interface UserRecord {
  user: HarnessUser;
  credential?: PasswordCredential;
  legacy: string | null;
  verified: boolean;
}

const snake = (key: string): string =>
  key.replace(/[A-Z]/g, (char) => `_${char.toLowerCase()}`);

/** Serialises an event with canonical field names: camelCase to snake_case, `*Ms` times as `*_ms`. */
function eventJson(event: IdentityEvent): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(event)
      .filter(([, value]) => value !== undefined)
      .map(([key, value]) => [
        key === "lockedUntilMs" ? "locked_until_ms" : snake(key),
        value,
      ]),
  );
}

function errorJson(error: unknown): Record<string, unknown> {
  if (error instanceof ExternalAuthError) {
    return { code: error.code, message: error.message };
  }
  if (!(error instanceof IdentityError)) return { code: "unexpected" };
  return {
    code: error.code,
    status: identityErrorStatus(error.code),
    ...(error.retryAfterMs !== undefined
      ? { retry_after_ms: error.retryAfterMs }
      : {}),
  };
}

/** One configured harness: services over fault-injecting stores. */
class State {
  readonly users = new HarnessUsers();
  readonly locks: MemoryLockoutStore;
  readonly lockout: DefaultAccountLockout;
  readonly rates = new MemoryRateLimitStore();
  readonly limiter: DefaultRateLimiter;
  readonly service: IdentityService<HarnessUser>;
  readonly mfaStore = new MemoryMfaStore();
  readonly tokenStore = new MemoryTokenFlowStore();
  readonly otpStore = new MemoryOtpStore();
  readonly mfa: MfaService;
  readonly transients = new Map<string, string>();
  readonly passkeyStore = new MemoryPasskeyStore();
  readonly passkeys?: PasskeyService;
  readonly relyingParty?: PasskeyRelyingParty;
  readonly external?: ExternalAuthFlow;
  /** What the library threw building the configured provider; every external op answers it. */
  readonly externalRefusal?: ExternalAuthError;

  readonly harness: Harness;

  constructor(harness: Harness, config: Configuration) {
    this.harness = harness;
    const clock = harness.clock;
    const lockStore = config.lockout?.store;
    this.locks = new MemoryLockoutStore({
      clock,
      ...(lockStore?.ttl_ms !== undefined
        ? { ttlMs: toMs(lockStore.ttl_ms) }
        : {}),
      ...(lockStore?.max_entries !== undefined
        ? { maxEntries: toMs(lockStore.max_entries) }
        : {}),
    });
    this.lockout = new DefaultAccountLockout({
      store: this.#lockStore(),
      clock,
      ...(config.lockout?.max_attempts !== undefined
        ? { maxAttempts: config.lockout.max_attempts }
        : {}),
      ...(config.lockout?.lock_duration_ms !== undefined
        ? { lockDurationMs: toMs(config.lockout.lock_duration_ms) }
        : {}),
    });
    const rateStore = this.#rateStore();
    const limiter = (
      limit: Limit | undefined,
    ): DefaultRateLimiter | undefined =>
      limit === undefined
        ? undefined
        : new DefaultRateLimiter({
            store: rateStore,
            clock,
            ...(limit.limit !== undefined ? { limit: limit.limit } : {}),
            ...(limit.window_ms !== undefined
              ? { windowMs: toMs(limit.window_ms) }
              : {}),
          });
    this.limiter = limiter(config.rate_limit ?? {})!;
    const users = this.users.store(harness.hit.bind(harness));
    const passwords = config.password
      ? new PasswordIdentityService({ iterations: config.password.iterations })
      : new PasswordIdentityService();
    const options: IdentityServiceOptions<HarnessUser> = {
      users,
      clock,
      onEvent: (event) => harness.emit(eventJson(event)),
      sleep: async (ms) => harness.wait(ms),
      ...(config.password ? { passwords } : {}),
      ...(config.legacy
        ? {
            legacyVerifiers: [
              pbkdf2Verifier(
                config.legacy.id === undefined ? {} : { id: config.legacy.id },
              ),
            ],
          }
        : {}),
      ...(config.resolver
        ? {
            resolveUnknownIdentifier: this.#resolver(
              config.resolver,
              users,
              passwords,
            ),
          }
        : {}),
      ...(config.lockout ? { lockout: this.lockout } : {}),
      ...(config.log_only ? { protectionMode: "log-only" as const } : {}),
      ...(config.failed_sign_in_floor_ms !== undefined
        ? { failedSignInFloorMs: config.failed_sign_in_floor_ms }
        : {}),
      ...(config.rate_limits?.default
        ? { rateLimiter: limiter(config.rate_limits.default) }
        : {}),
      ...(config.rate_limits?.sign_in
        ? { rateLimiters: { signIn: limiter(config.rate_limits.sign_in) } }
        : {}),
      ...(config.mail
        ? {
            tokens: new TokenFlowService({ store: this.#tokenStore(), clock }),
            delivery: this.#delivery(),
          }
        : {}),
      ...(config.mail?.codes
        ? {
            otp: {
              store: this.#otpStore(),
              digits: config.mail.codes.digits,
              ttlMs: config.mail.codes.ttl_ms,
              maxAttempts: config.mail.codes.max_attempts,
            },
          }
        : {}),
    };
    this.service = new IdentityService(options);
    const mfa = config.mfa;
    const mfaOptions: MfaServiceOptions = {
      store: this.#mfaStore(),
      clock,
      onEvent: (event) => harness.emit(eventJson(event)),
      ...(mfa?.recovery_code_count !== undefined
        ? { recoveryCodeCount: mfa.recovery_code_count }
        : {}),
      ...(mfa?.log_only ? { protectionMode: "log-only" as const } : {}),
      ...(mfa?.rate_limit ? { rateLimiter: limiter(mfa.rate_limit) } : {}),
      ...(mfa?.totp
        ? {
            totp: {
              ...(mfa.totp.algorithm
                ? { algorithm: mfa.totp.algorithm as never }
                : {}),
              ...(mfa.totp.digits !== undefined
                ? { digits: mfa.totp.digits }
                : {}),
              ...(mfa.totp.period_ms !== undefined
                ? { periodSeconds: mfa.totp.period_ms / 1000 }
                : {}),
            },
          }
        : {}),
    };
    this.mfa = new MfaService(mfaOptions);
    if (config.passkeys) {
      const pk = config.passkeys;
      this.relyingParty = {
        id: pk.rp_id,
        name: pk.rp_name,
        origins: pk.origins,
        ...(pk.top_origins === undefined ? {} : { topOrigins: pk.top_origins }),
        ...(pk.related_origins === undefined
          ? {}
          : { relatedOrigins: pk.related_origins }),
      };
      const passkeyOptions: PasskeyServiceOptions = {
        store: this.#passkeyStore(),
        challenges: this.#challengeStore(
          new MemoryPasskeyChallengeStore({ clock }),
        ),
        clock,
        onEvent: (event) => harness.emit(eventJson(event)),
        ...(pk.user_verification === undefined
          ? {}
          : { userVerification: pk.user_verification }),
        ...(pk.max_passkeys_per_user === undefined
          ? {}
          : { maxPasskeysPerUser: pk.max_passkeys_per_user }),
        ...(pk.challenge_ttl_ms === undefined
          ? {}
          : { challengeTtlMs: pk.challenge_ttl_ms }),
        ...(pk.algorithms === undefined
          ? {}
          : { algorithms: pk.algorithms as PasskeyAlgorithm[] }),
        ...(pk.rate_limit ? { rateLimiter: limiter(pk.rate_limit) } : {}),
        ...(pk.log_only ? { protectionMode: "log-only" as const } : {}),
      };
      this.passkeys = new PasskeyService(passkeyOptions);
    }
    if (config.external) {
      try {
        this.external = this.#external(config.external);
      } catch (error) {
        if (!(error instanceof ExternalAuthError)) throw error;
        this.externalRefusal = error;
      }
    }
  }

  /** The `external` setting: one provider and client whose every request goes to a fake upstream. */
  #external(config: External): ExternalAuthFlow {
    const clock = this.harness.clock;
    const fetch = this.harness.transport(config.upstream ?? {});
    const common = {
      clientId: config.client_id,
      ...(config.client_secret === undefined
        ? {}
        : { clientSecret: config.client_secret }),
      ...(config.scopes === undefined ? {} : { scopes: config.scopes }),
      fetch,
      clock,
    };
    let provider: ExternalProvider;
    switch (config.provider) {
      case "oidc":
        if (typeof config.issuer !== "string")
          throw new Error("external.issuer goes with provider: oidc");
        provider = oidcProvider({ ...common, issuer: config.issuer });
        break;
      case "oauth2":
        if (
          typeof config.authorization_endpoint !== "string" ||
          typeof config.token_endpoint !== "string"
        )
          throw new Error(
            "provider: oauth2 needs authorization_endpoint and token_endpoint",
          );
        provider = oauth2Provider({
          ...common,
          clientSecret: config.client_secret ?? "",
          id: "oauth2",
          displayName: "Example",
          authorizationEndpoint: config.authorization_endpoint,
          tokenEndpoint: config.token_endpoint,
          ...(config.userinfo_endpoint == null
            ? {}
            : { userInfoEndpoint: config.userinfo_endpoint }),
          defaultScopes: ["profile", "email"],
          mapProfile: ({ profile }) => harnessProfile(profile),
          ...(config.issuer === undefined ? {} : { issuer: config.issuer }),
          ...(config.require_iss === undefined
            ? {}
            : {
                authorizationResponseIssParameterSupported: config.require_iss,
              }),
          ...(config.uses_pkce === undefined
            ? {}
            : { usesPkce: config.uses_pkce }),
          ...(config.scope_separator === undefined
            ? {}
            : { scopeSeparator: config.scope_separator }),
          ...(config.authorization_params === undefined
            ? {}
            : { authorizationParams: config.authorization_params }),
        });
        break;
      case "microsoft":
        if (typeof config.audience !== "string")
          throw new Error("provider: microsoft needs audience");
        provider = microsoftProvider({
          ...common,
          audience: config.audience,
          clientSecret: config.client_secret ?? "",
        });
        break;
      case "google":
        provider = googleProvider({
          ...common,
          clientSecret: config.client_secret ?? "",
          ...(config.azp === undefined ? {} : { azp: config.azp }),
        });
        break;
      case "apple":
        if (
          typeof config.team_id !== "string" ||
          typeof config.key_id !== "string" ||
          typeof config.private_key !== "string"
        )
          throw new Error(
            "provider: apple needs team_id, key_id and private_key",
          );
        provider = appleProvider({
          clientId: config.client_id,
          teamId: config.team_id,
          keyId: config.key_id,
          privateKey: config.private_key,
          ...(config.scopes === undefined ? {} : { scopes: config.scopes }),
          fetch,
          clock,
        });
        break;
      case "github":
        provider = githubProvider({
          ...common,
          clientSecret: config.client_secret ?? "",
        });
        break;
      case "discord":
        provider = discordProvider({
          ...common,
          clientSecret: config.client_secret ?? "",
        });
        break;
      default:
        throw new Error(`external.provider ${config.provider} is not served`);
    }
    return new ExternalAuthFlow({
      provider,
      clock,
      ...(config.max_transient_age_ms === undefined
        ? {}
        : { maxTransientAgeMs: config.max_transient_age_ms }),
    });
  }

  externalFlow(): ExternalAuthFlow {
    if (this.externalRefusal) throw this.externalRefusal;
    if (!this.external) throw new BadArgs("configure external first");
    return this.external;
  }

  /** Keeps a stored transient under a fresh handle. */
  keep(stored: string): string {
    const handle = `transient-${this.transients.size + 1}`;
    this.transients.set(handle, stored);
    return handle;
  }

  stored(handle: string): string {
    const stored = this.transients.get(handle);
    if (stored === undefined) throw new BadArgs(`no transient ${handle}`);
    return stored;
  }

  /** The `resolver` setting: a resolver whose answer the scenario picks. */
  #resolver(
    config: Resolver,
    users: IdentityUserStore<HarnessUser>,
    passwords: PasswordIdentityService,
  ): NonNullable<
    IdentityServiceOptions<HarnessUser>["resolveUnknownIdentifier"]
  > {
    const { returns, password, login } = config;
    if (!returns || !RESOLVER_RETURNS.includes(returns))
      throw new Error(
        `resolver.returns must be one of ${RESOLVER_RETURNS.join(", ")}`,
      );
    if ((returns === "create") !== (typeof password === "string"))
      throw new Error(
        "resolver.password goes with returns: create, and only with it",
      );
    if ((returns === "existing") !== (typeof login === "string"))
      throw new Error(
        "resolver.login goes with returns: existing, and only with it",
      );
    return async ({ identifier, password: submitted }) => {
      switch (returns) {
        case "create":
          if (submitted !== password) return null;
          return await users.create(
            {
              login: identifier,
              email: identifier.includes("@") ? identifier : "",
            },
            await passwords.hash(submitted),
          );
        case "fail":
          throw new Error("the resolver failed");
        case "not_checked":
          throw new PasswordNotCheckedError();
        case "existing": {
          const record = [...this.users.records.values()].find(
            (candidate) => candidate.user.login === login,
          );
          return record ? { ...record.user } : null;
        }
        default:
          return null;
      }
    };
  }

  #lockStore(): LockoutStore {
    const inner = this.locks;
    const hit = this.harness.hit.bind(this.harness);
    return {
      get: async (user, now) => (
        await hit("lockout_store.get"),
        inner.get(user, now)
      ),
      increment: async (user, now) => (
        await hit("lockout_store.increment"),
        inner.increment(user, now)
      ),
      set: (user, record) => inner.set(user, record),
      lock: async (user, record, now) =>
        (await hit("lockout_store.lock"))
          ? undefined
          : inner.lock(user, record, now),
      release: async (user, max, now) => (
        await hit("lockout_store.release"),
        inner.release(user, max, now)
      ),
      clear: async (user) => (
        await hit("lockout_store.clear"),
        inner.clear(user)
      ),
    };
  }

  #passkeyStore(): PasskeyStore {
    const inner = this.passkeyStore;
    const hit = this.harness.hit.bind(this.harness);
    return {
      listPasskeys: async (userId, rpId) => (
        await hit("passkey_store.list"),
        inner.listPasskeys(userId, rpId)
      ),
      findPasskey: async (credentialId) => (
        await hit("passkey_store.find"),
        inner.findPasskey(credentialId)
      ),
      addPasskey: async (passkey, limit) => (
        await hit("passkey_store.add"),
        inner.addPasskey(passkey, limit)
      ),
      recordUse: async (credentialId, use) => (
        await hit("passkey_store.record_use"),
        inner.recordUse(credentialId, use)
      ),
      renamePasskey: async (userId, credentialId, name) => (
        await hit("passkey_store.rename"),
        inner.renamePasskey(userId, credentialId, name)
      ),
      removePasskey: async (userId, credentialId) => (
        await hit("passkey_store.remove"),
        inner.removePasskey(userId, credentialId)
      ),
    };
  }

  #challengeStore(inner: PasskeyChallengeStore): PasskeyChallengeStore {
    const hit = this.harness.hit.bind(this.harness);
    return {
      put: async (ceremonyId, challenge) => (
        await hit("challenge_store.put"),
        inner.put(ceremonyId, challenge)
      ),
      take: async (ceremonyId) => (
        await hit("challenge_store.take"),
        inner.take(ceremonyId)
      ),
    };
  }

  passkeyService(): {
    service: PasskeyService;
    relyingParty: PasskeyRelyingParty;
  } {
    if (!this.passkeys || !this.relyingParty)
      throw new BadArgs("configure passkeys first");
    return { service: this.passkeys, relyingParty: this.relyingParty };
  }

  #otpStore(): OtpStore {
    const inner = this.otpStore;
    const hit = this.harness.hit.bind(this.harness);
    return {
      create: async (record) => (
        await hit("otp_store.create"),
        inner.create(record)
      ),
      findActive: async (email, purpose) => (
        await hit("otp_store.find_active"),
        inner.findActive(email, purpose)
      ),
      recordAttempt: async (id) => (
        await hit("otp_store.record_attempt"),
        inner.recordAttempt(id)
      ),
      consume: async (id) => (
        await hit("otp_store.consume"),
        inner.consume(id)
      ),
      invalidateById: async (id) => (
        await hit("otp_store.invalidate_by_id"),
        inner.invalidateById(id)
      ),
      invalidate: async (email, purpose) => (
        await hit("otp_store.invalidate"),
        inner.invalidate(email, purpose)
      ),
    };
  }

  #tokenStore(): TokenFlowStore {
    const inner = this.tokenStore;
    const hit = this.harness.hit.bind(this.harness);
    return {
      save: async (record) => (
        await hit("token_store.save"),
        inner.save(record)
      ),
      get: async (hash) => (await hit("token_store.get"), inner.get(hash)),
      markConsumed: async (hash, at) => (
        await hit("token_store.mark_consumed"),
        inner.markConsumed(hash, at)
      ),
      deleteBySubject: async (purpose, subject) => (
        await hit("token_store.delete_by_subject"),
        inner.deleteBySubject(purpose, subject)
      ),
      replacePending: async (record) => (
        await hit("token_store.replace_pending"),
        inner.replacePending(record)
      ),
    };
  }

  /** Delivery hooks that write what they receive to the outbox, after the `delivery.send` fault point. */
  #delivery(): DeliveryHooks {
    const harness = this.harness;
    const link =
      (kind: string) =>
      async (message: DeliveryMessage): Promise<void> => {
        await harness.hit("delivery.send");
        harness.deliver({
          kind,
          to: message.to,
          user_id: message.subject,
          token: message.token.expose(),
          expires_at_ms: message.expiresAtMs,
          ...(kind === "sign_in_link"
            ? { binding: message.binding ?? null }
            : {}),
        });
      };
    return {
      sendPasswordReset: link("password_reset"),
      sendEmailVerification: link("email_verification"),
      sendAccountUnlock: link("account_unlock"),
      sendSignInLink: link("sign_in_link"),
      sendSignInCode: async (message: CodeDeliveryMessage) => {
        await harness.hit("delivery.send");
        harness.deliver({
          kind: "sign_in_code",
          to: message.to,
          user_id: message.subject,
          code: message.code.expose(),
          expires_at_ms: message.expiresAtMs,
        });
      },
    };
  }

  #rateStore(): RateLimitStore {
    const inner = this.rates;
    const hit = this.harness.hit.bind(this.harness);
    return {
      increment: async (key, windowMs, now) => (
        await hit("rate_store.increment"),
        inner.increment(key, windowMs, now)
      ),
      reset: async (key) => (await hit("rate_store.reset"), inner.reset(key)),
    };
  }

  /** Maps the store's writes onto the semantic fault points: confirm, rotate_recovery, advance, spend_recovery, disable, get. */
  #mfaStore(): MfaStore {
    const inner = this.mfaStore;
    const hit = this.harness.hit.bind(this.harness);
    const confirming = new Set<string>();
    return {
      getTotp: async (user) => (
        await hit("mfa_store.get"),
        inner.getTotp(user)
      ),
      setPendingTotp: (user, secret) => inner.setPendingTotp(user, secret),
      activateTotp: async (user, secret, step) => {
        await hit("mfa_store.confirm");
        const activated = await inner.activateTotp(user, secret, step);
        if (activated) confirming.add(user);
        else confirming.delete(user);
        return activated;
      },
      clearTotp: (user) => inner.clearTotp(user),
      advanceLastStep: async (user, step) => (
        await hit("mfa_store.advance"),
        inner.advanceLastStep(user, step)
      ),
      getRecoveryHashes: (user) => inner.getRecoveryHashes(user),
      setRecoveryHashes: async (user, hashes) => {
        const afterConfirm = confirming.delete(user);
        if (hashes.length === 0) await hit("mfa_store.disable");
        else if (!afterConfirm) await hit("mfa_store.rotate_recovery");
        return inner.setRecoveryHashes(user, hashes);
      },
      consumeRecoveryHash: async (user, hash) => (
        await hit("mfa_store.spend_recovery"),
        inner.consumeRecoveryHash(user, hash)
      ),
    };
  }
}

/**
 * The harness's in-memory user store, the one every identity scenario runs
 * through. `identity-harness.test.ts` runs the shared user-store contract on
 * it. Every method passes through its `users.<method>` fault point first.
 */
/** True when a new login or email would reach `user` as a sign-in identifier. */
const clashes = (user: HarnessUser, login: string, email: string): boolean =>
  [login, email].some(
    (value) => value !== "" && (value === user.login || value === user.email),
  ) || user.login === login;

export class HarnessUsers {
  readonly records: Map<string, UserRecord> = new Map();
  readonly sessions: Map<string, string> = new Map();
  failReset?: string;
  #nextUser = 0;
  #nextSession = 0;

  /** Adds a user with no password credential, around the fault points. */
  seed(
    login: string,
    email: string,
    legacy: string | null = null,
  ): string | undefined {
    const taken = [...this.records.values()].some(({ user }) =>
      clashes(user, login, email),
    );
    if (taken) return undefined;
    const user = { id: `user-${++this.#nextUser}`, login, email };
    this.records.set(user.id, { user, legacy, verified: false });
    return user.id;
  }

  /** Records a live session for the user, for the contract's revocation cases. */
  startSession(userId: string): string {
    const key = `session-${++this.#nextSession}`;
    this.sessions.set(key, userId);
    return key;
  }

  store(
    hit: (point: string) => Promise<unknown>,
  ): IdentityUserStore<HarnessUser> {
    const users = this.records;
    const find = (
      match: (user: HarnessUser) => boolean,
    ): HarnessUser | undefined => {
      const found = [...users.values()].find((record) =>
        match(record.user),
      )?.user;
      return found && { ...found };
    };
    const clone = <T>(value: T): T =>
      value === undefined ? value : structuredClone(value);
    return {
      create: async (profile, credential) => {
        await hit("users.create");
        const login = String(profile.login);
        const email = String(profile.email ?? "");
        if (find((user) => clashes(user, login, email))) {
          throw new IdentityError("identifier_taken");
        }
        const user = { id: `user-${++this.#nextUser}`, login, email };
        users.set(user.id, {
          user,
          credential: clone(credential),
          legacy: null,
          verified: false,
        });
        return { ...user };
      },
      findByIdentifier: async (id) => (
        await hit("users.find_by_identifier"),
        find(
          (user) =>
            user.login === id || (user.email !== "" && user.email === id),
        )
      ),
      findByEmail: async (email) => (
        await hit("users.find_by_email"),
        find((user) => user.email !== "" && user.email === email)
      ),
      emailOf: async (user) => (
        await hit("users.email_of"),
        users.get(user.id)?.user.email
      ),
      getCredential: async (id) => (
        await hit("users.get_credential"),
        clone(users.get(id)?.credential)
      ),
      setCredential: async (id, credential) => {
        await hit("users.set_credential");
        const record = users.get(id);
        if (record) record.credential = clone(credential);
      },
      resetCredential: async (id, credential) => {
        await hit("users.reset_credential");
        const record = users.get(id);
        if (!record) return 0;
        if (this.failReset !== undefined) {
          const step = this.failReset;
          this.failReset = undefined;
          throw new Error(`injected ${step} failure`);
        }
        let revoked = 0;
        for (const [key, owner] of this.sessions) {
          if (owner !== id) continue;
          this.sessions.delete(key);
          revoked++;
        }
        Object.assign(record, { credential: clone(credential), legacy: null });
        return revoked;
      },
      replaceCredential: async (id, expected, credential, binding) => {
        await hit("users.replace_credential");
        const record = users.get(id);
        if (!record || !sameCredential(record.credential, expected))
          return false;
        if (binding?.legacyCredential !== undefined) {
          if (record.legacy !== binding.legacyCredential) return false;
          record.legacy = null;
        }
        record.credential = clone(credential);
        return true;
      },
      markEmailVerified: async (id, email) => {
        await hit("users.mark_email_verified");
        const record = users.get(id);
        if (record && (email === undefined || email === record.user.email))
          record.verified = true;
      },
      getLegacyCredential: async (id) => (
        await hit("users.get_legacy_credential"),
        users.get(id)?.legacy ?? null
      ),
      clearLegacyCredential: async (id) => {
        await hit("users.clear_legacy_credential");
        const record = users.get(id);
        if (record) record.legacy = null;
      },
    };
  }
}

function sameCredential(
  a: PasswordCredential | undefined,
  b: PasswordCredential | undefined,
): boolean {
  if (a === undefined || b === undefined) return a === b;
  return (
    a.hash === b.hash &&
    a.salt === b.salt &&
    a.params?.algorithm === b.params?.algorithm &&
    a.params?.iterations === b.params?.iterations &&
    (a.params === undefined) === (b.params === undefined)
  );
}

const lockout = (status: {
  failures: number;
  locked: boolean;
  lockedUntilMs?: number;
}) => ({
  failures: status.failures,
  locked: status.locked,
  locked_until_ms: status.lockedUntilMs ?? null,
});

const record = (value: LockoutRecord) => ({
  failures: value.failures,
  locked_until_ms: value.lockedUntilMs ?? null,
});

type Op = (state: State, args: Record<string, unknown>) => Promise<unknown>;

/** A scenario sent arguments an op does not take: the harness answers 400. */
class BadArgs extends Error {}

const s = (value: unknown): string => {
  if (typeof value !== "string")
    throw new BadArgs(`expected a string, got ${JSON.stringify(value)}`);
  return value;
};
const n = (value: unknown): number => {
  if (!Number.isInteger(value))
    throw new BadArgs(`expected an integer, got ${JSON.stringify(value)}`);
  return value as number;
};
const method = (
  value: unknown,
): { method: "totp" | "recovery" } | undefined => {
  if (value === null) return undefined;
  if (value === "totp" || value === "recovery") return { method: value };
  throw new BadArgs(
    `expected null, "totp" or "recovery", got ${JSON.stringify(value)}`,
  );
};

/** Each op's arguments (`conformance/identity-ops.yaml`, `args`); `info` lists them. */
const OP_ARGS: Record<string, string[]> = {
  "users.get": ["id"],
  "users.seed": ["login", "email"],
  "users.import": ["login", "email", "legacy"],
  sign_up: ["login", "email", "password"],
  sign_in: ["identifier", "password"],
  reset_sign_in_throttle: ["identifier"],
  "lockout.reserve": ["user"],
  "lockout.release": ["user"],
  "lockout.reset": ["user"],
  "lockout.status": ["user"],
  "lockout_store.increment": ["user", "at_ms"],
  "lockout_store.get": ["user", "at_ms"],
  "lockout_store.size": [],
  "rate.check": ["key"],
  "rate.reset": ["key"],
  "rate_store.increment": ["key", "window_ms", "at_ms"],
  "rate_store.size": [],
  "mfa_store.activate": ["user", "secret", "step"],
  "mfa.start_enrollment": ["user", "issuer", "account_name"],
  "mfa.confirm_enrollment": ["user", "code"],
  "mfa.verify": ["user", "code", "method"],
  "mfa.regenerate_recovery_codes": ["user"],
  "mfa.disable": ["user"],
  "mfa.status": ["user"],
  request_password_reset: ["email"],
  reset_password: ["token", "password"],
  request_email_verification: ["user", "email"],
  verify_email: ["token", "session_user"],
  request_account_unlock: ["user", "email"],
  unlock_account: ["token"],
  request_sign_in_link: ["email", "binding"],
  consume_sign_in_link: ["token", "nonce", "require_binding"],
  request_sign_in_code: ["email"],
  verify_sign_in_code: ["email", "code"],
  "external.start": ["redirect_uri", "scopes", "prompt"],
  "external.finish": ["params", "transient"],
  "external.alter_transient": ["transient", "set"],
  "passkeys.start_registration": ["user_id", "name", "display_name"],
  "passkeys.finish_registration": [
    "ceremony_id",
    "user_id",
    "response",
    "name",
  ],
  "passkeys.start_authentication": ["user_id"],
  "passkeys.finish_authentication": ["ceremony_id", "response", "user_id"],
  "passkeys.list": ["user_id"],
  "passkeys.rename": ["user_id", "credential_id", "name"],
  "passkeys.remove": ["user_id", "credential_id"],
};

/** A passkey as scenarios read it: canonical names, times in epoch milliseconds, no public key. */
function passkeyJson(passkey: Passkey): Record<string, unknown> {
  return {
    credential_id: passkey.credentialId,
    user_id: passkey.userId,
    rp_id: passkey.rpId,
    sign_count: passkey.signCount,
    transports: passkey.transports,
    aaguid: passkey.aaguid,
    multi_device: passkey.multiDevice,
    backed_up: passkey.backedUp,
    name: passkey.name,
    created_at_ms: passkey.createdAt.getTime(),
    last_used_at_ms: passkey.lastUsedAt?.getTime() ?? null,
  };
}

/** Names a missing or extra argument, so a scenario mistake is a 400, never an answer. */
function argProblem(op: string, args: unknown): string | undefined {
  if (typeof args !== "object" || args === null || Array.isArray(args))
    return `${op}: args must be an object`;
  const wanted = OP_ARGS[op] ?? [];
  const extra = Object.keys(args).find((key) => !wanted.includes(key));
  if (extra) return `${op} takes no argument ${extra}`;
  const missing = wanted.find((key) => !Object.hasOwn(args, key));
  return missing ? `${op} needs argument ${missing}` : undefined;
}

/** The identity error codes an `error:` fault may name (`identity-ops.yaml`, `error_codes`). */
const ERROR_CODES: string[] = [
  "invalid_credentials",
  "invalid_token",
  "rate_limited",
  "weak_password",
  "identifier_taken",
  "email_not_verified",
  "mfa_not_enrolled",
  "mfa_already_enrolled",
  "passkey_limit_reached",
  "passkey_not_registered",
  "captcha_failed",
  "forbidden_origin",
];

const nullableString = (value: unknown): string | null => {
  if (value === null) return null;
  return s(value);
};

/** An authorization URL as scenarios read it: origin, path, and the query with repeated names as lists. */
function splitUrl(raw: string): Record<string, unknown> {
  const url = new URL(raw);
  const query: Record<string, string | string[]> = {};
  for (const [key, value] of url.searchParams) {
    const current = query[key];
    query[key] =
      current === undefined
        ? value
        : [...(Array.isArray(current) ? current : [current]), value];
  }
  return { origin: url.origin, path: url.pathname, query };
}

/** Callback parameters from a map whose list values repeat the name, in order. */
function callbackParams(value: unknown): URLSearchParams {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new BadArgs("params must map names to strings or lists of strings");
  const params = new URLSearchParams();
  for (const [key, inner] of Object.entries(value)) {
    for (const item of Array.isArray(inner) ? inner : [inner])
      params.append(key, s(item));
  }
  return params;
}

const OPS: Record<string, Op> = {
  "passkeys.start_registration": async (
    state,
    { user_id, name, display_name },
  ) => {
    const { service, relyingParty } = state.passkeyService();
    const { ceremonyId, options } = await service.startRegistration({
      relyingParty,
      user: {
        id: s(user_id),
        name: s(name),
        ...(display_name === null ? {} : { displayName: s(display_name) }),
      },
    });
    return { ceremony_id: ceremonyId, options };
  },
  "passkeys.finish_registration": async (
    state,
    { ceremony_id, user_id, response, name },
  ) => {
    const { service, relyingParty } = state.passkeyService();
    const result = await service.finishRegistration({
      relyingParty,
      ceremonyId: s(ceremony_id),
      userId: s(user_id),
      response: response as PasskeyRegistrationResponse,
      ...(name === null ? {} : { name: s(name) }),
    });
    return result.registered
      ? {
          status: "registered",
          passkey: passkeyJson(result.passkey),
          user_verified: result.userVerified,
        }
      : { status: "refused", reason: result.reason };
  },
  "passkeys.start_authentication": async (state, { user_id }) => {
    const { service, relyingParty } = state.passkeyService();
    const { ceremonyId, options } = await service.startAuthentication({
      relyingParty,
      ...(user_id === null ? {} : { userId: s(user_id) }),
    });
    return { ceremony_id: ceremonyId, options };
  },
  "passkeys.finish_authentication": async (
    state,
    { ceremony_id, response, user_id },
  ) => {
    const { service, relyingParty } = state.passkeyService();
    const result = await service.finishAuthentication({
      relyingParty,
      ceremonyId: s(ceremony_id),
      response: response as PasskeyAuthenticationResponse,
      ...(user_id === null ? {} : { userId: s(user_id) }),
    });
    return result.valid
      ? {
          status: "verified",
          user_id: result.userId,
          passkey: passkeyJson(result.passkey),
          user_verified: result.userVerified,
        }
      : { status: "refused", reason: result.reason };
  },
  "passkeys.list": async (state, { user_id }) => {
    const { service, relyingParty } = state.passkeyService();
    const passkeys = await service.listPasskeys(s(user_id), relyingParty.id);
    return { passkeys: passkeys.map(passkeyJson) };
  },
  "passkeys.rename": async (state, { user_id, credential_id, name }) => {
    const { service } = state.passkeyService();
    return {
      renamed: await service.renamePasskey(
        s(user_id),
        s(credential_id),
        s(name),
      ),
    };
  },
  "passkeys.remove": async (state, { user_id, credential_id }) => {
    const { service } = state.passkeyService();
    return {
      removed: await service.removePasskey(s(user_id), s(credential_id)),
    };
  },
  "external.start": async (state, { redirect_uri, scopes, prompt }) => {
    const { url, transient } = await state.externalFlow().start({
      redirectUri: s(redirect_uri),
      ...(scopes === null
        ? {}
        : {
            scopes: Array.isArray(scopes) ? scopes.map(s) : [s(scopes)],
          }),
      ...(prompt === null ? {} : { prompt: s(prompt) }),
    });
    return {
      url: splitUrl(url),
      transient: state.keep(
        JSON.stringify(storedExternalAuthTransient(transient)),
      ),
    };
  },
  "external.finish": async (state, { params, transient }) => {
    const flow = state.externalFlow();
    const restored = restoreExternalAuthTransient(
      JSON.parse(state.stored(s(transient))),
    );
    const profile = await flow.finish({
      params: callbackParams(params),
      transient: restored,
    });
    return {
      provider: profile.provider,
      subject: profile.subject,
      email: profile.email ?? null,
      email_verified: profile.emailVerified,
      name: profile.name ?? null,
      given_name: profile.givenName ?? null,
      family_name: profile.familyName ?? null,
      picture: profile.picture ?? null,
      raw: profile.raw,
    };
  },
  "external.alter_transient": async (state, { transient, set }) => {
    if (typeof set !== "object" || set === null || Array.isArray(set))
      throw new BadArgs("set must map stored-form fields to values");
    const stored = JSON.parse(state.stored(s(transient))) as Record<
      string,
      unknown
    >;
    return {
      transient: state.keep(JSON.stringify({ ...stored, ...set })),
    };
  },
  request_password_reset: async (state, { email }) => {
    await state.service.requestPasswordReset(s(email));
    return {};
  },
  reset_password: async (state, { token, password }) => {
    const reset = await state.service.resetPassword({
      token: s(token),
      password: s(password),
    });
    return { user_id: reset?.userId ?? null };
  },
  request_email_verification: async (state, { user, email }) => {
    await state.service.requestEmailVerification({
      userId: s(user),
      email: s(email),
    });
    return {};
  },
  verify_email: async (state, { token, session_user }) => {
    const result = await state.service.verifyEmail({
      token: s(token),
      sessionUserId: nullableString(session_user),
    });
    return result.status === "success"
      ? {
          status: result.status,
          user_id: result.userId,
          email: result.email ?? null,
        }
      : { status: result.status };
  },
  request_account_unlock: async (state, { user, email }) => {
    await state.service.requestAccountUnlock({
      userId: s(user),
      email: s(email),
    });
    return {};
  },
  unlock_account: async (state, { token }) => {
    const result = await state.service.unlockAccount(s(token));
    return result.status === "success"
      ? { status: result.status, user_id: result.userId }
      : { status: result.status };
  },
  request_sign_in_link: async (state, { email, binding }) => {
    const bound = nullableString(binding);
    await state.service.requestSignInLink(
      s(email),
      bound === null ? undefined : { binding: bound },
    );
    return {};
  },
  consume_sign_in_link: async (state, { token, nonce, require_binding }) => {
    if (typeof require_binding !== "boolean") {
      throw new BadArgs("require_binding must be a boolean");
    }
    const held = nullableString(nonce);
    const result = await state.service.consumeSignInLink(s(token), {
      ...(held === null ? {} : { nonce: held }),
      requireBinding: require_binding,
    });
    return result.status === "success"
      ? {
          status: result.status,
          user_id: result.userId,
          email: result.email ?? null,
        }
      : { status: result.status };
  },
  request_sign_in_code: async (state, { email }) => {
    await state.service.requestSignInCode(s(email));
    return {};
  },
  verify_sign_in_code: async (state, { email, code }) => {
    const result = await state.service.verifySignInCode({
      email: s(email),
      code: s(code),
    });
    return result.status === "success"
      ? { status: result.status, user_id: result.userId }
      : { status: result.status };
  },
  "users.get": async (state, { id }) => {
    const record = state.users.records.get(s(id));
    const credential = record?.credential;
    return {
      has_credential: credential !== undefined,
      credential_params: credential?.params
        ? {
            algorithm: credential.params.algorithm,
            iterations: credential.params.iterations,
          }
        : null,
      legacy: record?.legacy !== null && record?.legacy !== undefined,
      verified: record?.verified ?? false,
    };
  },
  "users.seed": async (state, { login, email }) => {
    const id = state.users.seed(s(login), s(email));
    if (id === undefined)
      throw new BadArgs("users.seed: the login or email is taken");
    return { user_id: id };
  },
  "users.import": async (state, { login, email, legacy }) => {
    const id = state.users.seed(s(login), s(email), s(legacy));
    if (id === undefined)
      throw new BadArgs("users.import: the login or email is taken");
    return { user_id: id };
  },
  sign_up: async (state, { login, email, password }) => {
    const user = await state.service.signUp({
      password: s(password),
      profile: { login: s(login), email: s(email) },
    });
    return { user_id: user.id };
  },
  sign_in: async (state, { identifier, password }) => {
    const user = await state.service.signIn({
      identifier: s(identifier),
      password: s(password),
    });
    return { user_id: user?.id ?? null };
  },
  reset_sign_in_throttle: async (state, { identifier }) => (
    await state.service.resetSignInThrottle(s(identifier)),
    {}
  ),
  "lockout.reserve": async (state, { user }) => {
    const result = await state.lockout.reserveAttempt(s(user));
    return { ...lockout(result), just_locked: result.justLocked };
  },
  "lockout.release": async (state, { user }) => (
    await state.lockout.releaseAttempt(s(user)),
    {}
  ),
  "lockout.reset": async (state, { user }) => (
    await state.lockout.reset(s(user)),
    {}
  ),
  "lockout.status": async (state, { user }) =>
    lockout(await state.lockout.status(s(user))),
  "lockout_store.increment": async (state, { user, at_ms }) =>
    record(await state.locks.increment(s(user), n(at_ms))),
  "lockout_store.get": async (state, { user, at_ms }) => {
    const value = await state.locks.get(s(user), n(at_ms));
    return value ? record(value) : null;
  },
  "lockout_store.size": async (state) => ({ size: state.locks.size }),
  "rate.check": async (state, { key }) => {
    const result = await state.limiter.check(s(key));
    return {
      allowed: result.allowed,
      remaining: result.remaining,
      reset_at_ms: result.resetAtMs,
      retry_after_ms: result.retryAfterMs,
    };
  },
  "rate.reset": async (state, { key }) => (
    await state.limiter.reset(s(key)),
    {}
  ),
  "rate_store.increment": async (state, { key, window_ms, at_ms }) => {
    const bucket = await state.rates.increment(s(key), n(window_ms), n(at_ms));
    return { count: bucket.count, reset_at_ms: bucket.resetAtMs };
  },
  "rate_store.size": async (state) => ({ size: state.rates.size }),
  "mfa_store.activate": async (state, { user, secret, step }) => {
    await state.mfaStore.setPendingTotp(s(user), s(secret));
    return {
      activated: await state.mfaStore.activateTotp(s(user), s(secret), n(step)),
    };
  },
  "mfa.start_enrollment": async (state, { user, issuer, account_name }) => {
    const start = await state.mfa.startEnrollment(s(user), {
      issuer: s(issuer),
      accountName: s(account_name),
    });
    return {
      secret: start.base32.expose(),
      provisioning_uri: start.otpauthUri.expose(),
    };
  },
  "mfa.confirm_enrollment": async (state, { user, code }) => {
    const result = await state.mfa.confirmEnrollment(s(user), s(code));
    return {
      confirmed: result.confirmed,
      recovery_codes: result.confirmed
        ? result.recoveryCodes.map((secret) => secret.expose())
        : [],
    };
  },
  "mfa.verify": async (state, { user, code, method: kind }) => {
    const result = await state.mfa.verify(s(user), s(code), method(kind));
    return {
      valid: result.valid,
      reason: result.valid ? null : result.reason,
      method: result.valid ? result.method : null,
      remaining_recovery_codes:
        result.valid && result.method === "recovery"
          ? result.remainingRecoveryCodes
          : null,
    };
  },
  "mfa.regenerate_recovery_codes": async (state, { user }) => ({
    recovery_codes: (await state.mfa.regenerateRecoveryCodes(s(user))).map(
      (secret) => secret.expose(),
    ),
  }),
  "mfa.disable": async (state, { user }) => (
    await state.mfa.disable(s(user)),
    {}
  ),
  "mfa.status": async (state, { user }) => ({
    status: await state.mfa.enrollmentStatus(s(user)),
  }),
};

/** The store methods the harness wraps (`conformance/identity-ops.yaml`, `fault_points`). */
const FAULT_POINTS = [
  ...[
    "create",
    "find_by_identifier",
    "find_by_email",
    "email_of",
    "get_credential",
    "set_credential",
    "replace_credential",
    "reset_credential",
    "mark_email_verified",
    "get_legacy_credential",
    "clear_legacy_credential",
  ].map((method) => `users.${method}`),
  ...["get", "increment", "lock", "release", "clear"].map(
    (method) => `lockout_store.${method}`,
  ),
  "rate_store.increment",
  "rate_store.reset",
  ...[
    "save",
    "get",
    "mark_consumed",
    "delete_by_subject",
    "replace_pending",
  ].map((method) => `token_store.${method}`),
  ...[
    "create",
    "find_active",
    "record_attempt",
    "consume",
    "invalidate_by_id",
    "invalidate",
  ].map((method) => `otp_store.${method}`),
  "delivery.send",
  ...[
    "confirm",
    "rotate_recovery",
    "advance",
    "spend_recovery",
    "disable",
    "get",
  ].map((point) => `mfa_store.${point}`),
  ...["list", "find", "add", "record_use", "rename", "remove"].map(
    (point) => `passkey_store.${point}`,
  ),
  "challenge_store.put",
  "challenge_store.take",
];

const FAULT_KEYS = [
  "optional",
  "plain",
  "error",
  "refuse",
  "after",
  "times",
  "before",
];

/**
 * Refuses a fault at a point the harness does not wrap, an unknown fault
 * field, a `before` call to an op it does not serve and a `before` clock step
 * it cannot apply, so no armed fault can be a silent no-op.
 */
function faultProblem(faults: unknown): string | undefined {
  if (typeof faults !== "object" || faults === null || Array.isArray(faults))
    return "faults must be an object";
  for (const [point, fault] of Object.entries(
    faults as Record<string, unknown>,
  )) {
    if (!FAULT_POINTS.includes(point))
      return `the harness does not wrap fault point ${point}`;
    if (typeof fault !== "object" || fault === null)
      return `fault ${point} must be an object`;
    const unknown = Object.keys(fault).find((key) => !FAULT_KEYS.includes(key));
    if (unknown) return `fault ${point} has unknown field ${unknown}`;
    const code = (fault as Fault).error;
    if (code !== undefined && !ERROR_CODES.includes(code))
      return `fault ${point}: ${code} is not an identity error code`;
    for (const step of (fault as Fault).before ?? []) {
      const kinds = Object.keys(step).filter((key) => key !== "args");
      if (
        kinds.length !== 1 ||
        (step.call === undefined) === (step.clock === undefined)
      ) {
        return `fault ${point}: a before step is exactly one of call or clock`;
      }
      if (step.call !== undefined && !OPS[step.call]) {
        return `fault ${point}: the harness does not serve before op ${step.call}`;
      }
      if (step.call !== undefined) {
        const bad = argProblem(step.call, step.args ?? {});
        if (bad) return `fault ${point}: ${bad}`;
      }
      if (step.clock !== undefined) {
        const keys = Object.keys(step.clock);
        const ok =
          keys.length === 1 &&
          (Number.isInteger(step.clock.set_ms) ||
            (Number.isInteger(step.clock.advance_ms) &&
              step.clock.advance_ms! > 0));
        if (!ok)
          return `fault ${point}: a before clock step needs exactly one of set_ms or a positive advance_ms`;
      }
    }
  }
  return undefined;
}

/** The harness: one state per configure, a clock, armed faults and an event sink. */
class Harness {
  readonly clock = new ManualClock(START_MS);
  state?: State;
  faults: Record<string, Fault> = {};
  hits = new Map<string, number>();
  fired = new Map<string, number>();
  running = new Set<string>();
  sink?: Record<string, unknown>[];
  outbox?: Record<string, unknown>[];
  waited?: number;
  befores?: Answer[];
  /** Set when the harness itself failed mid-call; the call answers 500. */
  broken?: string;
  /** Requests the transport refused because no fake upstream stands in for their host. */
  unmapped: string[] = [];
  /** Requests the library sent without refusing redirects (`redirect` other than "error" or "manual"). */
  redirectsFollowed: string[] = [];

  /**
   * A `fetch` that sends each `https://<host>` request to the fake upstream
   * mapped for that host, with the original host in `x-forwarded-host`. It
   * rewrites scheme and authority only: it never follows a redirect, retries,
   * or adds a timeout or size limit of its own. Any other URL is recorded and
   * refused, and the runner fails the scenario. A request whose redirect mode
   * would follow a redirect is recorded too, and also fails the scenario, so
   * a scenario that answers with a redirect shows what the library itself
   * would do rather than what this transport does.
   */
  transport(upstream: Record<string, string>): typeof fetch {
    return async (input, init) => {
      const request = input instanceof Request ? input : undefined;
      const original = new URL(request ? request.url : String(input));
      const target =
        original.protocol === "https:" ? upstream[original.host] : undefined;
      if (target === undefined) {
        this.unmapped.push(original.href);
        throw new TypeError(
          `no fake upstream stands in for ${original.origin}`,
        );
      }
      const mode = init?.redirect ?? request?.redirect ?? "follow";
      if (mode !== "error" && mode !== "manual") {
        this.redirectsFollowed.push(original.href);
      }
      const headers = new Headers(request?.headers);
      new Headers(init?.headers).forEach((value, key) =>
        headers.set(key, value),
      );
      headers.set("x-forwarded-host", original.host);
      const body =
        init?.body ?? (request ? await request.arrayBuffer() : undefined);
      return await globalThis.fetch(
        new URL(`${original.pathname}${original.search}`, target),
        {
          method: init?.method ?? request?.method ?? "GET",
          headers,
          ...(body === undefined || body === null ? {} : { body }),
          ...((init?.signal ?? request?.signal)
            ? { signal: (init?.signal ?? request?.signal)! }
            : {}),
          redirect: mode === "error" ? "error" : "manual",
        },
      );
    };
  }

  setFaults(faults: Record<string, Fault>): void {
    this.faults = faults;
    this.hits.clear();
    this.fired.clear();
    this.running.clear();
  }

  wait(ms: number): void {
    if (this.waited !== undefined) this.waited += ms;
  }

  emit(event: Record<string, unknown>): void {
    this.sink?.push(event);
  }

  deliver(entry: Record<string, unknown>): void {
    this.outbox?.push(entry);
  }

  moveClock(body: ClockBody): string | undefined {
    const keys = Object.keys(body ?? {});
    if (keys.length === 1 && Number.isInteger(body.set_ms)) {
      this.clock.set(body.set_ms!);
      return undefined;
    }
    if (
      keys.length === 1 &&
      Number.isInteger(body.advance_ms) &&
      body.advance_ms! > 0
    ) {
      this.clock.advance(body.advance_ms!);
      return undefined;
    }
    return "the body is { set_ms } or { advance_ms } in epoch milliseconds";
  }

  /** Applies the fault armed at `point`; resolves true when a lock must be refused. */
  async hit(point: string): Promise<boolean> {
    const fault = this.faults[point];
    if (!fault || this.running.has(point)) return false;
    const n = this.hits.get(point) ?? 0;
    this.hits.set(point, n + 1);
    const after = fault.after ?? 0;
    if (n < after || (fault.times !== undefined && n >= after + fault.times))
      return false;
    this.fired.set(point, (this.fired.get(point) ?? 0) + 1);
    if (fault.before?.length) {
      this.running.add(point);
      const outer = this.befores;
      try {
        for (const step of fault.before) {
          if (step.clock) {
            const refused = this.moveClock(step.clock);
            if (refused)
              this.broken = `before clock step at ${point}: ${refused}`;
            continue;
          }
          const answer = await this.invoke(step.call!, step.args ?? {}, true);
          outer?.push({ op: step.call, ...answer });
        }
      } finally {
        this.running.delete(point);
        this.befores = outer;
      }
    }
    if (fault.plain) throw new Error(`harness fault at ${point}`);
    if (fault.error) throw new IdentityError(fault.error as never);
    return fault.refuse === true;
  }

  async invoke(
    op: string,
    args: Record<string, unknown>,
    record: boolean,
  ): Promise<Answer> {
    const answer: Answer = {};
    const events: Record<string, unknown>[] = [];
    const outbox: Record<string, unknown>[] = [];
    const befores: Answer[] = [];
    const previous = {
      sink: this.sink,
      outbox: this.outbox,
      befores: this.befores,
      waited: this.waited,
    };
    if (record) {
      this.sink = events;
      this.outbox = outbox;
      this.befores = befores;
      this.waited = 0;
    }
    let waited = 0;
    try {
      answer.ok = await OPS[op]!(this.state!, args);
    } catch (error) {
      if (error instanceof BadArgs) throw error;
      answer.error = errorJson(error);
    } finally {
      if (record) {
        waited = this.waited ?? 0;
        this.sink = previous.sink;
        this.outbox = previous.outbox;
        this.befores = previous.befores;
        this.waited = previous.waited;
      }
    }
    if (this.unmapped.length) {
      answer.unmapped = this.unmapped;
      this.unmapped = [];
    }
    if (this.redirectsFollowed.length) {
      answer.redirects_followed = this.redirectsFollowed;
      this.redirectsFollowed = [];
    }
    if (record) {
      answer.events = events;
      answer.outbox = outbox;
      answer.waited_ms = Math.round(waited);
      if (befores.length) answer.before_answers = befores;
    }
    answer.now_ms = this.clock.now();
    return answer;
  }

  async handle(
    method: string,
    path: string,
    body: unknown,
  ): Promise<[number, unknown]> {
    if (method === "GET" && path === "/__conformance/info") {
      return [
        200,
        {
          language: "typescript",
          role: "identity",
          ops: Object.keys(OPS),
          op_args: OP_ARGS,
          fault_points: FAULT_POINTS,
          error_codes: ERROR_CODES,
        },
      ];
    }
    if (method === "GET" && path === "/__conformance/identity/faults") {
      return [200, { fired: Object.fromEntries(this.fired) }];
    }
    if (method !== "POST") return [404, { error: "not_found" }];
    switch (path) {
      case "/__conformance/identity/reset":
        this.state = undefined;
        this.clock.set(START_MS);
        this.setFaults({});
        return [204, undefined];
      case "/__conformance/clock": {
        const refused = this.moveClock(body as ClockBody);
        return refused
          ? [400, { error: "invalid_request", error_description: refused }]
          : [200, { now_ms: this.clock.now() }];
      }
      case "/__conformance/identity/configure": {
        const config = (body ?? {}) as Configuration;
        const unknown = unknownKey(config as Record<string, unknown>);
        if (unknown)
          return [
            400,
            {
              error: "invalid_request",
              error_description: `unknown field ${unknown}`,
            },
          ];
        const badFault = faultProblem(config.faults ?? {});
        if (badFault)
          return [
            400,
            { error: "invalid_request", error_description: badFault },
          ];
        try {
          this.state = new State(this, config);
        } catch (error) {
          return [
            400,
            { error: "invalid_request", error_description: String(error) },
          ];
        }
        this.setFaults(config.faults ?? {});
        return [204, undefined];
      }
      case "/__conformance/identity/faults": {
        const badFault = faultProblem(body ?? {});
        if (badFault)
          return [
            400,
            { error: "invalid_request", error_description: badFault },
          ];
        this.setFaults((body ?? {}) as Record<string, Fault>);
        return [204, undefined];
      }
      case "/__conformance/identity/call":
      case "/__conformance/identity/batch":
      case "/__conformance/identity/parallel": {
        if (!this.state) return [503, { error: "not_seeded" }];
        const single = path.endsWith("/call");
        const calls = single
          ? [body as { op: string; args?: Record<string, unknown> }]
          : (
              body as {
                calls: { op: string; args?: Record<string, unknown> }[];
              }
            ).calls;
        const unknownOp = calls.find((call) => !OPS[call.op]);
        if (unknownOp) return [404, { error: "unknown_op", op: unknownOp.op }];
        for (const call of calls) {
          const bad = argProblem(call.op, call.args ?? {});
          if (bad)
            return [400, { error: "invalid_request", error_description: bad }];
        }
        this.broken = undefined;
        try {
          let answers: Answer[];
          if (path.endsWith("/parallel")) {
            answers = await Promise.all(
              calls.map((call) => this.invoke(call.op, call.args ?? {}, false)),
            );
          } else {
            answers = [];
            for (const call of calls)
              answers.push(await this.invoke(call.op, call.args ?? {}, true));
          }
          if (this.broken)
            return [
              500,
              { error: "harness_failure", error_description: this.broken },
            ];
          return [200, single ? answers[0] : { answers }];
        } catch (error) {
          if (error instanceof BadArgs)
            return [
              400,
              { error: "invalid_request", error_description: error.message },
            ];
          throw error;
        }
      }
      default:
        return [404, { error: "not_found" }];
    }
  }
}

async function readJson(request: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(chunk as Buffer);
  const text = Buffer.concat(chunks).toString("utf8");
  return text ? JSON.parse(text) : undefined;
}

/** Starts the harness on loopback and resolves its origin. */
export async function startIdentityHarness(
  port = 0,
): Promise<{ url: string; close: () => Promise<void> }> {
  const harness = new Harness();
  const server = createServer(
    (request: IncomingMessage, response: ServerResponse) => {
      void (async () => {
        let status = 500;
        let payload: unknown = { error: "server_error" };
        try {
          const body = await readJson(request);
          [status, payload] = await harness.handle(
            request.method ?? "GET",
            new URL(request.url ?? "/", "http://x").pathname,
            body,
          );
        } catch (error) {
          status = 400;
          payload = {
            error: "invalid_request",
            error_description: String(error),
          };
        }
        response.writeHead(
          status,
          payload === undefined ? {} : { "content-type": "application/json" },
        );
        response.end(
          payload === undefined ? undefined : JSON.stringify(payload),
        );
      })();
    },
  );
  await new Promise<void>((resolve) =>
    server.listen(port, "127.0.0.1", resolve),
  );
  const { port: bound } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${bound}`,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

if (import.meta.main) {
  const portFlag = process.argv.indexOf("--port");
  const { url } = await startIdentityHarness(
    portFlag > 0 ? Number(process.argv[portFlag + 1]) : 0,
  );
  console.log(`Listening on ${url}`);
  if (process.argv.includes("--exit-with-stdin")) {
    process.stdin.on("end", () => process.exit(0));
    process.stdin.resume();
  }
  for (const signal of ["SIGTERM", "SIGINT"] as const)
    process.on(signal, () => process.exit(0));
}

/**
 * The fixed profile mapping `conformance/HARNESS.md` gives provider: oauth2:
 * `id` (a string, or an integer as its decimal text) is the subject, and the
 * string members and a boolean `email_verified` pass through by name.
 */
function harnessProfile(
  profile: Record<string, unknown>,
): OAuth2ProfileMapping {
  const text = (name: string): string | undefined => {
    const value = profile[name];
    return typeof value === "string" ? value : undefined;
  };
  const id = profile.id;
  const subject =
    typeof id === "string"
      ? id
      : typeof id === "number" && Number.isSafeInteger(id)
        ? String(id)
        : "";
  const mapping: OAuth2ProfileMapping = { subject };
  const email = text("email");
  if (email !== undefined) mapping.email = email;
  if (typeof profile.email_verified === "boolean") {
    mapping.emailVerified = profile.email_verified;
  }
  const name = text("name");
  if (name !== undefined) mapping.name = name;
  const given = text("given_name");
  if (given !== undefined) mapping.givenName = given;
  const family = text("family_name");
  if (family !== undefined) mapping.familyName = family;
  const picture = text("picture");
  if (picture !== undefined) mapping.picture = picture;
  return mapping;
}
