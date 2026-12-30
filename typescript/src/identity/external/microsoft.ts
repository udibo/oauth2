/**
 * Microsoft sign-in connector for any work, school or personal account, or
 * for one Microsoft Entra directory.
 *
 * @module
 */

import { Secret, type SecretInput } from "../../models/secret.ts";
import type { AuthorizationServerMetadata } from "../../models/responses.ts";
import {
  type DiscoveryCache,
  MemoryDiscoveryCache,
} from "../../client/discovery-cache.ts";
import { type Clock, systemClock } from "../../utils/clock.ts";
import {
  defaultFetch,
  packageDeadlineSignal,
} from "../../utils/_default-fetch.ts";
import { generateCodeChallenge } from "../../utils/pkce.ts";
import {
  assertAuthorizationResponseIssuer,
  assertIdTokenClaims,
  describeError,
  idTokenClockTolerance,
  isProviderUrl,
  PROVIDER_REQUEST_TIMEOUT_MS,
  readProviderText,
  sanitizeProviderText,
} from "./_shared.ts";
import { assertAccessTokenHash, providerKeySet } from "./_id-token-keys.ts";
import { readExternalTokens, refreshExternalTokens } from "./_connection.ts";
import { runTokenExchange } from "./_token-exchange.ts";
import { ExternalAuthError } from "./errors.ts";
import type {
  ExternalAuthorizationUrlInput,
  ExternalConnection,
  ExternalConnectionProvider,
  ExternalProfile,
  ExternalProfileInput,
  ExternalTokens,
} from "./provider.ts";

const PROVIDER_ID = "microsoft";
const AUTHORITY = "https://login.microsoftonline.com";

/** The issuer Microsoft's shared documents and keys name, never a real one. */
const ISSUER_TEMPLATE = `${AUTHORITY}/{tenantid}/v2.0`;

/** The directory every personal Microsoft account belongs to. */
const PERSONAL_ACCOUNT_DIRECTORY = "9188040d-6c67-4c5b-b112-36a304b66dad";

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Options for {@link microsoftProvider}. */
export interface MicrosoftProviderOptions {
  /** Application (client) ID from the Microsoft Entra app registration. */
  clientId: string;
  /** A client secret's value (not its ID) from the same registration. */
  clientSecret: SecretInput;
  /**
   * Who may sign in: `"common"` for any work, school or personal account,
   * `"organizations"` for work and school accounts only, or one directory's
   * ID (a GUID, not a domain name). The app registration's supported account
   * types must allow the same accounts.
   */
  audience: string;
  /**
   * Scopes requested by default. Defaults to `["openid", "email", "profile"]`.
   * `openid` and `profile` are required: without `profile` Microsoft leaves
   * out the `oid` claim, and the sign-in is refused.
   */
  scopes?: string[];
  /**
   * Clock tolerance, in seconds, for the id_token's `exp`, `nbf` and `iat`
   * claims. Defaults to 120.
   */
  clockToleranceSeconds?: number;
  /**
   * Fetch implementation for all provider traffic. Defaults to
   * `globalThis.fetch`. A wrapper must pass `init` through intact: its
   * `redirect` and `signal` carry the connector's redirect refusal and timeout.
   */
  fetch?: typeof fetch;
  /**
   * Cache Microsoft's discovery document is read from and written to. Supply
   * one when the connector is rebuilt per request. The entry has its own key,
   * so another connector sharing the cache never reads it as an ordinary
   * issuer's document.
   */
  discoveryCache?: DiscoveryCache;
  /**
   * Time source for the id_token's time claims and the discovery and JWKS
   * caches. Defaults to the system clock; tests pass a manual clock.
   */
  clock?: Clock;
}

/**
 * Creates a Microsoft connector with id `"microsoft"`.
 *
 * **Subject:** `<tid>:<oid>` in lowercase, the directory ID and the user's
 * object ID from the id_token. Microsoft's `sub` is different for every app
 * registration, so it is not used; it stays on {@link ExternalProfile.raw}.
 *
 * **Email:** `emailVerified` is always `false`. Any directory's administrator
 * can set a user's `email` to any address, and Microsoft's optional claim about
 * the address's domain, `xms_edov`, has not been tested against such
 * directories. It stays on {@link ExternalProfile.raw}; do not link accounts by
 * it. `email_verified` is ignored. UserInfo is not called; the profile is the
 * id_token's claims.
 *
 * **Issuer:** Microsoft's shared discovery documents name the issuer as a
 * template. The id_token's `iss` must be that template filled in with its own
 * `tid`, `audience` must allow that directory, and the key that signed the
 * token must be published for the same issuer. For one directory's ID, its
 * discovery document must name that directory. A callback `iss` (RFC 9207)
 * that no allowed directory could send is refused before the code is redeemed,
 * and one that differs from the id_token's `iss` is refused after.
 *
 * The signature, `aud`, `azp`, `nonce`, time and `at_hash` checks are those of
 * {@link oidcProvider}.
 *
 * To keep a connection to someone's account, add the `offline_access` scope to
 * the start call; Microsoft sends no refresh token without it. Microsoft has no
 * endpoint that ends one app's tokens, so
 * {@link ExternalConnectionProvider.revokeTokens} always resolves `false`: the
 * person removes the app at https://myapps.microsoft.com or
 * https://account.live.com/consent/Manage.
 *
 * Only Microsoft's global cloud (`login.microsoftonline.com`) is supported.
 *
 * @throws {ExternalAuthError} `configuration` when `audience` is none of the
 *   accepted values, or `clockToleranceSeconds` is negative or not finite.
 *
 * @example
 * ```ts
 * const flow = new ExternalAuthFlow({
 *   provider: microsoftProvider({
 *     clientId: process.env.MICROSOFT_CLIENT_ID!,
 *     clientSecret: process.env.MICROSOFT_CLIENT_SECRET!,
 *     audience: "common",
 *   }),
 * });
 * ```
 */
export function microsoftProvider(
  options: MicrosoftProviderOptions,
): ExternalConnectionProvider {
  const { clientId } = options;
  const clientSecret = Secret.from(options.clientSecret);
  const audience = parseAudience(options.audience);
  const leewaySeconds = idTokenClockTolerance(
    PROVIDER_ID,
    options.clockToleranceSeconds,
  );
  const clock = options.clock ?? systemClock;
  const discoveryCache =
    options.discoveryCache ?? new MemoryDiscoveryCache({ clock });
  const fetchImpl: typeof fetch = (input, init) =>
    (options.fetch ?? defaultFetch)(input, init);
  const authority = `${AUTHORITY}/${audience}/v2.0`;
  const documentIssuer = GUID.test(audience) ? authority : ISSUER_TEMPLATE;

  function assertMetadata(metadata: AuthorizationServerMetadata): void {
    if (metadata.issuer !== documentIssuer) {
      throw configuration(
        `Microsoft's discovery document names issuer ` +
          `"${sanitizeProviderText(String(metadata.issuer))}", but audience ` +
          `"${audience}" requires "${documentIssuer}".`,
      );
    }
    for (const name of [
      "authorization_endpoint",
      "token_endpoint",
      "jwks_uri",
    ] as const) {
      const endpoint = metadata[name];
      if (typeof endpoint !== "string" || !isProviderUrl(endpoint)) {
        throw configuration(
          `Microsoft's discovery document has no usable "${name}".`,
        );
      }
    }
  }

  async function download(): Promise<AuthorizationServerMetadata> {
    try {
      const res = await fetchImpl(
        `${authority}/.well-known/openid-configuration`,
        {
          headers: { Accept: "application/json" },
          redirect: "error",
          signal: packageDeadlineSignal(
            AbortSignal.timeout(PROVIDER_REQUEST_TIMEOUT_MS),
          ),
        },
      );
      if (!res.ok) {
        await res.body?.cancel();
        throw new TypeError(`HTTP ${res.status}`);
      }
      const document: unknown = JSON.parse(
        await readProviderText(res, PROVIDER_ID, "the discovery endpoint"),
      );
      if (typeof document !== "object" || document === null) {
        throw new TypeError("not a JSON object");
      }
      return document as AuthorizationServerMetadata;
    } catch (error) {
      throw new ExternalAuthError(
        PROVIDER_ID,
        "configuration",
        `could not read Microsoft's discovery document for audience ` +
          `"${audience}" (${describeError(error)}). Check that the directory ` +
          `ID is right, then try again.`,
        { cause: error },
      );
    }
  }

  async function discover(): Promise<
    AuthorizationServerMetadata & {
      authorization_endpoint: string;
      token_endpoint: string;
      jwks_uri: string;
    }
  > {
    const { metadata } = await discoveryCache.resolve(
      `${authority}#${PROVIDER_ID}`,
      async () => {
        const document = await download();
        assertMetadata(document);
        return document;
      },
    );
    assertMetadata(metadata);
    return metadata as Awaited<ReturnType<typeof discover>>;
  }

  function allowsDirectory(tid: string): boolean {
    const directory = tid.toLowerCase();
    if (audience === "common") return true;
    if (audience === "organizations") {
      return directory !== PERSONAL_ACCOUNT_DIRECTORY;
    }
    return directory === audience;
  }

  function assertCallbackIssuer(
    iss: string | undefined,
    required: boolean,
  ): void {
    if (iss === ISSUER_TEMPLATE) {
      throw new ExternalAuthError(
        PROVIDER_ID,
        "invalid_callback",
        `the callback's "iss" is Microsoft's issuer template, not a ` +
          `directory's issuer. Ask the user to start again.`,
      );
    }
    const tid = iss?.slice(AUTHORITY.length + 1, -"/v2.0".length) ?? "";
    assertAuthorizationResponseIssuer({
      provider: PROVIDER_ID,
      iss,
      issuer:
        GUID.test(tid) && allowsDirectory(tid) ? issuerOf(tid) : documentIssuer,
      required,
    });
  }

  const keySet = providerKeySet({
    provider: PROVIDER_ID,
    label: "Microsoft",
    jwksUri: async () => (await discover()).jwks_uri,
    fetch: fetchImpl,
    clock,
    requireKid: true,
  });

  async function verifyIdToken(
    idToken: string,
    accessToken: unknown,
    input: ExternalProfileInput,
  ): Promise<{ claims: Record<string, unknown>; subject: string }> {
    const { claims, key } = await keySet.verify(idToken);
    const tid = guidClaim(claims, "tid");
    const issuer = issuerOf(tid);
    assertIdTokenClaims({
      provider: PROVIDER_ID,
      claims,
      issuer,
      clientId,
      expectedNonce: input.nonce,
      now: clock.now(),
      leewaySeconds,
    });
    const keyIssuer = (key as { issuer?: unknown }).issuer;
    if (keyIssuer !== issuer && keyIssuer !== ISSUER_TEMPLATE) {
      throw refused(
        `the key that signed the id_token is not published for its issuer ` +
          `"${issuer}".`,
      );
    }
    if (!allowsDirectory(tid)) {
      throw refused(
        `the account belongs to directory "${tid}", which audience ` +
          `"${audience}" does not allow.`,
      );
    }
    if (input.iss !== undefined && input.iss !== issuer) {
      throw new ExternalAuthError(
        PROVIDER_ID,
        "invalid_callback",
        `the callback's "iss" names another directory than the id_token's. ` +
          `Ask the user to start again.`,
      );
    }
    await assertAccessTokenHash(PROVIDER_ID, claims, accessToken);
    const oid = guidClaim(claims, "oid");
    return { claims, subject: `${tid}:${oid}`.toLowerCase() };
  }

  async function connect(input: ExternalProfileInput): Promise<{
    profile: ExternalProfile;
    raw: Record<string, unknown>;
    requestedAtMs: number;
  }> {
    const metadata = await discover();
    assertCallbackIssuer(
      input.iss,
      metadata.authorization_response_iss_parameter_supported === true,
    );
    const requestedAtMs = clock.now();
    const { value: idToken, raw } = await runTokenExchange({
      provider: PROVIDER_ID,
      displayName: "Microsoft",
      endpoint: metadata.token_endpoint,
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: input.code,
        redirect_uri: input.redirectUri,
        client_id: clientId,
        client_secret: clientSecret.expose(),
        ...(input.codeVerifier === undefined
          ? {}
          : { code_verifier: input.codeVerifier }),
      }),
      requiredField: "id_token",
      fetch: fetchImpl,
      httpErrorHint:
        `Check the client ID, the client secret's value and expiry, and the ` +
        `redirect URI in the Microsoft Entra app registration.`,
      tokenErrorHint: tokenErrorHint,
    });
    const { claims, subject } = await verifyIdToken(
      idToken,
      raw.access_token,
      input,
    );
    const profile: ExternalProfile = {
      provider: PROVIDER_ID,
      subject,
      email: asString(claims.email),
      emailVerified: false,
      name: asString(claims.name),
      givenName: asString(claims.given_name),
      familyName: asString(claims.family_name),
      raw: claims,
    };
    return { profile, raw, requestedAtMs };
  }

  return {
    id: PROVIDER_ID,
    displayName: "Microsoft",
    defaultScopes: options.scopes ?? ["openid", "email", "profile"],
    usesPkce: true,
    usesNonce: true,
    async buildAuthorizationUrl(
      input: ExternalAuthorizationUrlInput,
    ): Promise<string> {
      const url = new URL((await discover()).authorization_endpoint);
      url.searchParams.set("response_type", "code");
      url.searchParams.set("client_id", clientId);
      url.searchParams.set("redirect_uri", input.redirectUri);
      url.searchParams.set("scope", input.scopes.join(" "));
      url.searchParams.set("state", input.state);
      if (input.nonce) url.searchParams.set("nonce", input.nonce);
      if (input.codeVerifier) {
        url.searchParams.set(
          "code_challenge",
          await generateCodeChallenge(input.codeVerifier),
        );
        url.searchParams.set("code_challenge_method", "S256");
      }
      if (input.prompt) url.searchParams.set("prompt", input.prompt);
      return url.toString();
    },
    async fetchProfile(input: ExternalProfileInput): Promise<ExternalProfile> {
      return (await connect(input)).profile;
    },
    async fetchConnection(
      input: ExternalProfileInput,
    ): Promise<ExternalConnection> {
      const { profile, raw, requestedAtMs } = await connect(input);
      return {
        profile,
        tokens: readExternalTokens(raw, {
          provider: PROVIDER_ID,
          requestedAtMs,
        }),
      };
    },
    async refreshTokens(refreshToken: Secret): Promise<ExternalTokens | null> {
      const { token_endpoint: endpoint } = await discover();
      return await refreshExternalTokens({
        provider: PROVIDER_ID,
        displayName: "Microsoft",
        endpoint,
        fetch: fetchImpl,
        refreshToken,
        clientParams: {
          client_id: clientId,
          client_secret: clientSecret.expose(),
        },
        endedCodes: ["interaction_required", "consent_required"],
        requestedAtMs: clock.now(),
      });
    },
    revokeTokens(): Promise<boolean> {
      return Promise.resolve(false);
    },
  };
}

function configuration(message: string): ExternalAuthError {
  return new ExternalAuthError(PROVIDER_ID, "configuration", message);
}

function refused(message: string): ExternalAuthError {
  return new ExternalAuthError(PROVIDER_ID, "provider_error", message);
}

function parseAudience(audience: string): string {
  if (audience === "common" || audience === "organizations") return audience;
  if (typeof audience === "string" && GUID.test(audience)) {
    return audience.toLowerCase();
  }
  throw configuration(
    `audience must be "common", "organizations" or a directory ID (a GUID), ` +
      `not "${sanitizeProviderText(String(audience))}".`,
  );
}

function issuerOf(tid: string): string {
  return `${AUTHORITY}/${tid}/v2.0`;
}

function guidClaim(claims: Record<string, unknown>, name: string): string {
  const value = claims[name];
  if (typeof value !== "string" || !GUID.test(value)) {
    throw refused(
      `id_token has no "${name}" claim that is a GUID. Request the "openid" ` +
        `and "profile" scopes, and use the v2.0 endpoint.`,
    );
  }
  return value;
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" && value !== "" ? value : undefined;
}

function tokenErrorHint(code: string | undefined): string {
  if (code === "invalid_client") {
    return `Microsoft rejected the client credentials.`;
  }
  if (code === "invalid_grant") {
    return (
      `Microsoft rejected the code: it expired, was already used, or the ` +
      `redirect URI does not match the registered one. Ask the user to start ` +
      `again.`
    );
  }
  return `Request the "openid" scope, without which there is no id_token.`;
}
