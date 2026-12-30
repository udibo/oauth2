/**
 * The contract between {@link ExternalAuthFlow} and a concrete external
 * provider connector ({@link oidcProvider}, {@link googleProvider},
 * {@link githubProvider}, {@link microsoftProvider}, or your own).
 *
 * A provider's job ends at returning a verified, normalized
 * {@link ExternalProfile}. What the app does with it — create a user, link an
 * account, reject — is app code; the library deliberately stores nothing.
 *
 * @module
 */

import { rejectLegacyTime } from "../../utils/_time-options.ts";
import { Secret } from "../../models/secret.ts";

/**
 * A verified, normalized profile returned by an external provider after a
 * successful sign-in. This is the connector layer's entire output — account
 * creation/linking is the app's job.
 */
export interface ExternalProfile {
  /** The provider id the profile came from (e.g. `"google"`). */
  provider: string;
  /**
   * The provider's stable unique id for the user (OIDC `sub`, GitHub user
   * id). Key identities by `(provider, subject)` — never by email, which can
   * change or be reassigned.
   */
  subject: string;
  /** The user's email address, when the provider shared one. */
  email?: string;
  /**
   * `true` only when the provider positively asserted the email is verified
   * (OIDC `email_verified: true`, GitHub's `verified` flag on the email the
   * connector chose). Defaults to
   * `false` — treat unverified emails as attacker-controllable input and do
   * not auto-link accounts on them.
   */
  emailVerified: boolean;
  /** Display name, when shared. */
  name?: string;
  /** Given (first) name, when shared. */
  givenName?: string;
  /** Family (last) name, when shared. */
  familyName?: string;
  /** Avatar/profile picture URL, when shared. */
  picture?: string;
  /**
   * The provider's raw claims/profile payload, for app-specific fields the
   * normalized shape omits (e.g. Google's `hd`, GitHub's `login`).
   */
  raw: Record<string, unknown>;
}

/**
 * The per-authorization transient state {@link ExternalAuthFlow.start}
 * returns. JSON-serializable by construction — put it in a sealed cookie or
 * your session store and hand it back to {@link ExternalAuthFlow.finish} on
 * the callback. It is the only state the flow needs; the library stores
 * nothing.
 */
export interface ExternalAuthTransient {
  /** CSRF token echoed back by the provider as the callback `state` param. */
  state: string;
  /**
   * PKCE code verifier, present when the provider uses PKCE. `JSON.stringify`
   * writes a placeholder for it: persist the transient with
   * {@link storedExternalAuthTransient}.
   */
  codeVerifier?: Secret;
  /** OIDC replay-protection nonce, present when the provider uses one. */
  nonce?: string;
  /** The id of the provider the attempt was started with. */
  provider: string;
  /** The redirect URI the authorization request was built with. */
  redirectUri: string;
  /** Unix ms when the attempt started; bounds the callback window. */
  createdAtMs: number;
}

/**
 * An {@link ExternalAuthTransient} with its code verifier as plain text, the
 * form to write to a sealed cookie or session store as JSON.
 */
export interface StoredExternalAuthTransient extends Omit<
  ExternalAuthTransient,
  "codeVerifier" | "createdAtMs"
> {
  /** Start time in Unix milliseconds. */
  createdAt: number;
  /** The PKCE code verifier's text. */
  codeVerifier?: string;
}

/**
 * The JSON-safe form of a transient: its code verifier exposed. Seal or
 * encrypt the result; it holds the verifier in plain text.
 *
 * @example
 * ```ts
 * import {
 *   type ExternalAuthTransient,
 *   storedExternalAuthTransient,
 * } from "@udibo/oauth2/identity/external";
 *
 * declare const transient: ExternalAuthTransient;
 * const json = JSON.stringify(storedExternalAuthTransient(transient));
 * ```
 */
export function storedExternalAuthTransient(
  transient: ExternalAuthTransient,
): StoredExternalAuthTransient {
  rejectLegacyTime(transient, "createdAt", "Ms");
  const { codeVerifier, createdAtMs, ...other } = transient;
  const rest = { ...other, createdAt: createdAtMs };
  return codeVerifier === undefined
    ? rest
    : { ...rest, codeVerifier: codeVerifier.expose() };
}

/**
 * Wraps a stored transient's code verifier again, the reverse of
 * {@link storedExternalAuthTransient}.
 *
 * @throws {TypeError} When the code verifier is not a string, or is the
 * placeholder a transient written without
 * {@link storedExternalAuthTransient} holds.
 *
 * @example
 * ```ts
 * import {
 *   restoreExternalAuthTransient,
 *   type StoredExternalAuthTransient,
 * } from "@udibo/oauth2/identity/external";
 *
 * declare const json: string;
 * const transient = restoreExternalAuthTransient(
 *   JSON.parse(json) as StoredExternalAuthTransient,
 * );
 * ```
 */
export function restoreExternalAuthTransient(
  stored: StoredExternalAuthTransient,
): ExternalAuthTransient {
  const { codeVerifier, createdAt, ...other } = stored;
  const rest = { ...other, createdAtMs: createdAt };
  return codeVerifier === undefined
    ? rest
    : { ...rest, codeVerifier: new Secret(codeVerifier) };
}

/**
 * A provider's tokens for one account, for calling its API with the access the
 * person granted. Both tokens are credentials: store them encrypted, and never
 * send either to a browser.
 */
export interface ExternalTokens {
  /** The bearer token for the provider's API. */
  accessToken: Secret;
  /**
   * The token that gets the next access token. Absent when the provider sent
   * none. After {@link ExternalConnectionProvider.refreshTokens} that means the
   * one already held still applies.
   */
  refreshToken?: Secret;
  /** When the access token expires, in epoch milliseconds, if the provider said. */
  accessTokenExpiresAtMs?: number;
  /** When the refresh token expires, in epoch milliseconds, if the provider said. */
  refreshTokenExpiresAtMs?: number;
  /**
   * The scopes the provider says it granted, which may be fewer than you asked
   * for. Absent when it did not say: then they are the ones requested, or after
   * a refresh the ones already held.
   */
  scopes?: string[];
}

/** A connected account: whose it is, and the tokens for it. */
export interface ExternalConnection {
  /** The account the person connected, verified as for a sign-in. */
  profile: ExternalProfile;
  /** The provider's tokens for that account. */
  tokens: ExternalTokens;
}

/** Input to {@link ExternalProvider.buildAuthorizationUrl}. */
export interface ExternalAuthorizationUrlInput {
  /** The callback URL registered with the provider for this app. */
  redirectUri: string;
  /** CSRF token to send as the `state` parameter. */
  state: string;
  /** PKCE code verifier to derive the S256 challenge from, when PKCE is on. */
  codeVerifier?: string;
  /** OIDC nonce to bind into the id_token, when the provider uses one. */
  nonce?: string;
  /** Scopes to request (already defaulted by the flow). */
  scopes: string[];
  /** OIDC `prompt` parameter (e.g. `"select_account"`), when requested. */
  prompt?: string;
}

/** Input to {@link ExternalProvider.fetchProfile}. */
export interface ExternalProfileInput {
  /** The authorization code from the callback. */
  code: string;
  /** The redirect URI the flow was started with (must match the exchange). */
  redirectUri: string;
  /** The PKCE code verifier from the transient, when PKCE was used. */
  codeVerifier?: string;
  /** The expected id_token `nonce` from the transient, when one was sent. */
  nonce?: string;
  /**
   * The callback's `iss` parameter (RFC 9207), when it carried one. Refuse
   * the callback before redeeming `code` when this is not exactly the
   * provider's issuer, or when it is missing and the provider advertises
   * `authorization_response_iss_parameter_supported`. The flow has already
   * refused a callback with more than one `iss`.
   */
  iss?: string;
}

/**
 * What a connector must provide for {@link ExternalAuthFlow} to drive it.
 *
 * The flow owns the cross-provider policy (state generation and timing-safe
 * verification, transient expiry, callback error surfacing); the provider
 * owns the wire protocol (authorize URL shape, code exchange, id_token nonce
 * validation, profile normalization). Implement this only for providers the
 * built-in connectors, including the generic {@link oidcProvider} and
 * {@link oauth2Provider}, cannot cover.
 */
export interface ExternalProvider {
  /** Stable id used in {@link ExternalProfile.provider} and error messages. */
  readonly id: string;
  /** Human-readable name for buttons and logs (e.g. `"Google"`). */
  readonly displayName: string;
  /** Scopes requested when the caller passes none. */
  readonly defaultScopes: string[];
  /** Whether the flow should generate a PKCE code verifier for this provider. */
  readonly usesPkce: boolean;
  /** Whether the flow should generate an OIDC nonce for this provider. */
  readonly usesNonce: boolean;
  /**
   * Builds the provider's authorization URL for the given per-attempt values.
   *
   * @throws {ExternalAuthError} `configuration` when the provider cannot
   *   resolve its authorization endpoint (e.g. OIDC discovery failed).
   */
  buildAuthorizationUrl(input: ExternalAuthorizationUrlInput): Promise<string>;
  /**
   * Exchanges the authorization code and returns the verified, normalized
   * profile. Implementations must validate the id_token `nonce` against
   * `input.nonce` when one was sent, and should check `input.iss` before the
   * exchange as {@link ExternalProfileInput.iss} describes.
   *
   * @throws {ExternalAuthError} `provider_error` when the exchange or profile
   *   fetch fails, `nonce_mismatch` when the id_token nonce does not match,
   *   `invalid_callback` when `input.iss` is refused.
   */
  fetchProfile(input: ExternalProfileInput): Promise<ExternalProfile>;
}

/**
 * A connector that can also keep access to the person's account after the
 * callback: hand over the provider's tokens, refresh them and revoke them.
 * Drive it with {@link ExternalAuthFlow.finishConnection}.
 *
 * Every built-in connector but {@link appleProvider} is one. Ask for only the
 * scopes the work needs, on a separate visit from sign-in, so nobody has to
 * grant them just to sign in.
 */
export interface ExternalConnectionProvider extends ExternalProvider {
  /**
   * Does what {@link ExternalProvider.fetchProfile} does, with the same checks,
   * and returns the provider's tokens along with the profile.
   *
   * @throws {ExternalAuthError} As {@link ExternalProvider.fetchProfile}, and
   *   `provider_error` when the response has no bearer access token.
   */
  fetchConnection(input: ExternalProfileInput): Promise<ExternalConnection>;
  /**
   * Gets a new access token. Returns `null` when the provider says the refresh
   * token no longer works, because it expired or was revoked or replaced, or
   * that the person has to agree again: ask them to connect the account again.
   * An id_token in the answer is ignored.
   *
   * Many providers replace the refresh token on every use. Run one refresh at a
   * time for a connection, and store the new refresh token, when there is one,
   * before using the new access token.
   *
   * @throws {ExternalAuthError} `provider_error` when the provider could not be
   *   reached or answered anything else, and `configuration` when it refused
   *   your client credentials or its discovery document could not be read. The
   *   refresh token may still work after either, so keep it.
   */
  refreshTokens(refreshToken: Secret): Promise<ExternalTokens | null>;
  /**
   * Asks the provider to end `tokens`. Resolves `true` when it did, or when
   * they had already ended, and `false` when the provider has no way to do it:
   * delete the tokens, and tell the person where to remove the app's access.
   *
   * What ends is up to the provider. Some end every token your client holds for
   * the person, not only these. Others end only the refresh token at once, and
   * the access token works until it expires.
   *
   * @throws {ExternalAuthError} `provider_error` when the provider could not be
   *   reached or refused, and `configuration` when it refused your client
   *   credentials or its discovery document could not be read. The tokens may
   *   still work. Do not let this keep your copy of them: delete it after a few
   *   tries.
   */
  revokeTokens(
    tokens: Pick<ExternalTokens, "accessToken" | "refreshToken">,
  ): Promise<boolean>;
}
