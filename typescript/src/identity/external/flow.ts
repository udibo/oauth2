/**
 * The provider-agnostic two-step flow for external (social) sign-in:
 * {@link ExternalAuthFlow.start} builds the redirect and hands back a
 * serializable transient; {@link ExternalAuthFlow.finish} verifies the
 * callback and returns the normalized profile.
 *
 * @module
 */

import { rejectLegacyTime } from "../../utils/_time-options.ts";
import { Secret } from "../../models/secret.ts";
import { type Clock, systemClock } from "../../utils/clock.ts";
import { DUPLICATE_ISS_PROBLEM } from "../../client/_issuer-refusal.ts";
import { timingSafeEqualString } from "../../utils/crypto.ts";
import { generateCodeVerifier, generateState } from "../../utils/pkce.ts";
import { sanitizeProviderText } from "../../utils/text.ts";
import { ExternalAuthError } from "./errors.ts";
import { isCallbackUri } from "./_shared.ts";
import type {
  ExternalAuthTransient,
  ExternalConnection,
  ExternalConnectionProvider,
  ExternalProfile,
  ExternalProfileInput,
  ExternalProvider,
} from "./provider.ts";

/** Default {@link ExternalAuthFlowOptions.maxTransientAgeMs}: 10 minutes. */
export const DEFAULT_MAX_TRANSIENT_AGE_MS: number = 10 * 60 * 1000;

/** Options for {@link ExternalAuthFlow}. */
export interface ExternalAuthFlowOptions {
  /** The connector to drive (e.g. `googleProvider(…)`). */
  provider: ExternalProvider;
  /**
   * Lifetime of a transient in ms: {@link ExternalAuthFlow.finish} rejects the
   * attempt as expired once it is this old or older. Bounds the window in which a stolen transient
   * or callback URL stays usable. Defaults to
   * {@link DEFAULT_MAX_TRANSIENT_AGE_MS}.
   */
  maxTransientAgeMs?: number;
  /** Time source for transient ages. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
}

/** Input to {@link ExternalAuthFlow.start}. */
export interface ExternalAuthStartInput {
  /** The callback URL registered with the provider for this app. */
  redirectUri: string;
  /** Override the provider's default scopes. */
  scopes?: string[];
  /** OIDC `prompt` parameter (e.g. `"select_account"`). */
  prompt?: string;
}

/** Result of {@link ExternalAuthFlow.start}. */
export interface ExternalAuthStartResult {
  /** The provider authorization URL to redirect the user's browser to. */
  url: string;
  /**
   * Per-attempt state to persist in a cookie/session and hand back to
   * {@link ExternalAuthFlow.finish}. JSON-serializable and contains no tokens,
   * but the PKCE verifier and nonce are secrets — keep it sealed or
   * server-side.
   */
  transient: ExternalAuthTransient;
}

/** Input to {@link ExternalAuthFlow.finish}. */
export interface ExternalAuthFinishInput {
  /** The callback URL's search params (or the full URL / query string). */
  params: URL | URLSearchParams | string;
  /** The transient produced by the matching {@link ExternalAuthFlow.start}. */
  transient: ExternalAuthTransient;
}

/**
 * Drives one external provider through the authorization-code redirect dance
 * without the library storing anything: {@link start} returns the redirect URL
 * plus a JSON-serializable {@link ExternalAuthTransient} for the caller to keep
 * (sealed cookie or session), and {@link finish} takes the callback params and
 * that transient back and returns the verified {@link ExternalProfile}.
 *
 * The flow itself performs no network I/O — inject `fetch` on the provider to
 * stub the network in tests. Create one flow per configured provider.
 *
 * @example
 * ```ts
 * const flow = new ExternalAuthFlow({
 *   provider: googleProvider({ clientId, clientSecret }),
 * });
 *
 * // GET /auth/social/google — redirect to Google, transient into a cookie.
 * const { url, transient } = await flow.start({
 *   redirectUri: "https://app.example.com/auth/social/google/callback",
 * });
 *
 * // GET /auth/social/google/callback — verify and normalize.
 * const profile = await flow.finish({
 *   params: new URL(request.url).searchParams,
 *   transient,
 * });
 * // App code decides: look up (profile.provider, profile.subject), create
 * // or link a user, then start your own session.
 * ```
 */
export class ExternalAuthFlow {
  /** The connector this flow drives. */
  readonly provider: ExternalProvider;
  readonly #maxTransientAgeMs: number;
  readonly #clock: Clock;

  /** Creates a flow for one configured provider. */
  constructor(options: ExternalAuthFlowOptions) {
    this.provider = options.provider;
    this.#maxTransientAgeMs =
      options.maxTransientAgeMs ?? DEFAULT_MAX_TRANSIENT_AGE_MS;
    this.#clock = options.clock ?? systemClock;
  }

  /**
   * Begins a sign-in attempt: generates the per-attempt `state` (plus a PKCE
   * verifier and OIDC nonce when the provider uses them), builds the
   * provider's authorization URL, and returns both. Persist the transient
   * (e.g. sealed cookie) and redirect the browser to `url`.
   *
   * @throws {ExternalAuthError} `configuration` when the callback URI is
   *   not https (plain http is allowed only on a host written exactly
   *   `localhost`, `127.0.0.1` or `[::1]`, or on a subdomain of `localhost`
   *   such as `tenant.localhost`), or when the provider cannot
   *   resolve its endpoints (e.g. OIDC discovery failed).
   */
  async start(input: ExternalAuthStartInput): Promise<ExternalAuthStartResult> {
    if (!isCallbackUri(input.redirectUri)) {
      throw new ExternalAuthError(
        this.provider.id,
        "configuration",
        `the callback URI must be https, or plain http on localhost, ` +
          `a *.localhost host, 127.0.0.1 or [::1], with no user information ` +
          `or fragment.`,
      );
    }
    const state = generateState();
    const codeVerifier = this.provider.usesPkce
      ? generateCodeVerifier()
      : undefined;
    const nonce = this.provider.usesNonce ? generateState() : undefined;
    const scopes = input.scopes ?? this.provider.defaultScopes;
    const url = await this.provider.buildAuthorizationUrl({
      redirectUri: input.redirectUri,
      state,
      codeVerifier,
      nonce,
      scopes,
      prompt: input.prompt,
    });
    return {
      url,
      transient: {
        state,
        ...(codeVerifier === undefined
          ? {}
          : { codeVerifier: new Secret(codeVerifier) }),
        nonce,
        provider: this.provider.id,
        redirectUri: input.redirectUri,
        createdAtMs: this.#clock.now(),
      },
    };
  }

  /**
   * Completes a sign-in attempt from the provider callback: checks the
   * transient belongs to this flow's provider, enforces the max transient
   * age, verifies `state` with a timing-safe compare, and only then surfaces a
   * provider `error` callback param. A callback that repeats `state`, `code`,
   * `iss`, `error` or `error_description` is refused; a single `iss` is handed to the provider, which checks it against
   * its issuer (RFC 9207) before it exchanges the code. The provider then
   * (for nonce-using providers) validates the id_token nonce, and the
   * normalized profile is returned.
   *
   * @throws {ExternalAuthError} with a code describing the failure — see
   *   {@link ExternalAuthErrorCode} for how app code should respond to each.
   */
  async finish(input: ExternalAuthFinishInput): Promise<ExternalProfile> {
    return await this.provider.fetchProfile(this.#acceptCallback(input));
  }

  /**
   * Completes an attempt to connect an account: checks the callback exactly as
   * {@link finish} does, and returns the provider's tokens along with the
   * profile, for calling the provider's API later. Use {@link finish} to sign
   * someone in, which never hands you the tokens.
   *
   * Check that the person connecting is still the one who started, for example
   * by keeping the transient in their session.
   *
   * @throws {ExternalAuthError} As {@link finish}, and `configuration` when the
   *   connector is not an {@link ExternalConnectionProvider}.
   *
   * @example
   * ```ts
   * const provider = googleProvider({
   *   clientId,
   *   clientSecret,
   *   accessType: "offline",
   * });
   * const flow = new ExternalAuthFlow({ provider });
   * const { url, transient } = await flow.start({
   *   redirectUri: "https://app.example.com/connections/google/callback",
   *   scopes: ["openid", "https://www.googleapis.com/auth/calendar.readonly"],
   *   prompt: "consent",
   * });
   *
   * // GET /connections/google/callback
   * const { profile, tokens } = await flow.finishConnection({
   *   params: new URL(request.url).searchParams,
   *   transient,
   * });
   *
   * // Later, when the access token has expired:
   * const refreshed = tokens.refreshToken
   *   ? await provider.refreshTokens(tokens.refreshToken)
   *   : null;
   * ```
   */
  async finishConnection(
    input: ExternalAuthFinishInput,
  ): Promise<ExternalConnection> {
    const { provider } = this;
    if (!isConnectionProvider(provider)) {
      throw new ExternalAuthError(
        provider.id,
        "configuration",
        `this connector can sign people in but not hand over the provider's ` +
          `tokens. Use one that implements ExternalConnectionProvider.`,
      );
    }
    return await provider.fetchConnection(this.#acceptCallback(input));
  }

  #acceptCallback(input: ExternalAuthFinishInput): ExternalProfileInput {
    const { transient } = input;
    const providerId = this.provider.id;
    if (transient.provider !== providerId) {
      throw new ExternalAuthError(
        providerId,
        "configuration",
        `callback was given a transient started for provider ` +
          `"${transient.provider}" — the app routed the callback to the ` +
          `wrong flow. Route each provider's callback to the flow built ` +
          `with that provider.`,
      );
    }
    if (
      transient.codeVerifier !== undefined &&
      !Secret.is(transient.codeVerifier)
    ) {
      throw new ExternalAuthError(
        providerId,
        "configuration",
        `the transient's codeVerifier is not a Secret — the app saved the ` +
          `transient as JSON without storedExternalAuthTransient. Persist it ` +
          `with storedExternalAuthTransient and read it back with ` +
          `restoreExternalAuthTransient.`,
      );
    }
    rejectLegacyTime(transient, "createdAt", "Ms");
    if (!Number.isFinite(transient.createdAtMs))
      throw new TypeError("Expected finite createdAtMs");
    if (transient.createdAtMs > this.#clock.now()) {
      throw new ExternalAuthError(
        providerId,
        "transient_expired",
        `sign-in attempt was started in the future, so its transient was not ` +
          `written by this flow. Ask the user to start signing in again.`,
      );
    }
    if (this.#clock.now() - transient.createdAtMs >= this.#maxTransientAgeMs) {
      throw new ExternalAuthError(
        providerId,
        "transient_expired",
        `sign-in attempt expired (${this.#maxTransientAgeMs}ms or older). ` +
          `Ask the user to start signing in again.`,
      );
    }

    const params = toSearchParams(input.params);
    const repeated = REPEATABLE_NEVER.find(
      (name) => params.getAll(name).length > 1,
    );
    if (repeated === "iss") {
      throw new ExternalAuthError(
        providerId,
        "invalid_callback",
        `${DUPLICATE_ISS_PROBLEM}. Ask the user to start again.`,
      );
    }
    if (repeated) {
      throw new ExternalAuthError(
        providerId,
        "invalid_callback",
        `callback repeats the "${repeated}" parameter, so it is not one ` +
          `provider's answer. Ask the user to start again.`,
      );
    }
    const state = params.get("state");
    if (!state) {
      throw new ExternalAuthError(
        providerId,
        "invalid_callback",
        `callback is missing the "state" parameter — the URL is not a ` +
          `provider callback, or the provider dropped the state.`,
      );
    }
    if (!timingSafeEqualString(state, transient.state)) {
      throw new ExternalAuthError(
        providerId,
        "state_mismatch",
        `callback "state" does not match this sign-in attempt — possible ` +
          `CSRF, or a stale/mixed-up attempt. Ask the user to start again.`,
      );
    }

    const rawProviderError = params.get("error");
    if (rawProviderError) {
      const providerError = sanitizeProviderText(rawProviderError);
      const description = sanitizeProviderText(
        params.get("error_description") ?? "",
      );
      throw new ExternalAuthError(
        providerId,
        "provider_error",
        `provider returned an error on the callback: "${providerError}"` +
          (description ? ` (${description})` : "") +
          `. "access_denied" means the user cancelled; ` +
          `"redirect_uri_mismatch" means the redirectUri is not registered ` +
          `with the provider exactly as sent.`,
      );
    }

    const code = params.get("code");
    if (!code) {
      throw new ExternalAuthError(
        providerId,
        "invalid_callback",
        `callback is missing the "code" parameter.`,
      );
    }

    return {
      code,
      redirectUri: transient.redirectUri,
      codeVerifier: transient.codeVerifier?.expose(),
      nonce: transient.nonce,
      iss: params.get("iss") ?? undefined,
    };
  }
}

function isConnectionProvider(
  provider: ExternalProvider,
): provider is ExternalConnectionProvider {
  return "fetchConnection" in provider;
}

// A callback carries each of these once; a repeat is a forged or mixed-up URL.
const REPEATABLE_NEVER = [
  "state",
  "code",
  "iss",
  "error",
  "error_description",
] as const;

function toSearchParams(
  input: URL | URLSearchParams | string,
): URLSearchParams {
  if (input instanceof URLSearchParams) return input;
  if (input instanceof URL) return input.searchParams;
  try {
    return new URL(input).searchParams;
  } catch {
    const queryStart = input.indexOf("?");
    const query = queryStart === -1 ? input : input.slice(queryStart + 1);
    const hashStart = query.indexOf("#");
    return new URLSearchParams(
      hashStart === -1 ? query : query.slice(0, hashStart),
    );
  }
}
