/**
 * Discord sign-in preset over the generic {@link oauth2Provider} connector.
 *
 * @module
 */

import type { SecretInput } from "../../models/secret.ts";
import { oauth2Provider } from "./oauth2.ts";
import type { Clock } from "../../utils/clock.ts";
import type { ExternalConnectionProvider } from "./provider.ts";

const DISCORD_AUTHORIZE_URL = "https://discord.com/api/oauth2/authorize";
const DISCORD_TOKEN_URL = "https://discord.com/api/oauth2/token";
const DISCORD_REVOCATION_URL = "https://discord.com/api/oauth2/token/revoke";
const DISCORD_USER_URL = "https://discord.com/api/users/@me";

/** Options for {@link discordProvider}. */
export interface DiscordProviderOptions {
  /** Client ID of the Discord application (OAuth2 tab). */
  clientId: string;
  /** The matching client secret. */
  clientSecret: SecretInput;
  /** Scopes requested by default. Defaults to `["identify", "email"]`. */
  scopes?: string[];
  /**
   * Fetch implementation for all provider traffic. Defaults to
   * `globalThis.fetch`. A wrapper must pass `init` through intact: its
   * `redirect` and `signal` carry the connector's redirect refusal and timeout.
   */
  fetch?: typeof fetch;
  /**
   * Time source for when a connection's tokens expire. Defaults to
   * {@linkcode systemClock}.
   */
  clock?: Clock;
}

function avatarUrl(user: Record<string, unknown>): string | undefined {
  const id = user.id;
  const avatar = user.avatar;
  if (
    typeof id === "string" &&
    /^[0-9]+$/.test(id) &&
    typeof avatar === "string" &&
    /^(a_)?[0-9a-f]{1,64}$/.test(avatar)
  ) {
    const ext = avatar.startsWith("a_") ? "gif" : "png";
    return `https://cdn.discordapp.com/avatars/${id}/${avatar}.${ext}`;
  }
  return undefined;
}

/**
 * Creates a Discord connector with id `"discord"`.
 *
 * Discord advertises a mandatory callback issuer and S256 PKCE. This preset
 * uses {@link oauth2Provider} with Discord’s fixed endpoints. The profile
 * is read from `GET /users/@me`: the subject is the Discord user id,
 * `emailVerified` reflects Discord's `verified` flag for the account email, and
 * the display name prefers the global display name over the legacy username.
 * The `/users/@me` payload is available on {@link ExternalProfile.raw}.
 *
 * @example
 * ```ts
 * const flow = new ExternalAuthFlow({
 *   provider: discordProvider({
 *     clientId: process.env.DISCORD_CLIENT_ID!,
 *     clientSecret: process.env.DISCORD_CLIENT_SECRET!,
 *   }),
 * });
 * ```
 */
export function discordProvider(
  options: DiscordProviderOptions,
): ExternalConnectionProvider {
  return oauth2Provider({
    id: "discord",
    issuer: "https://discord.com",
    authorizationResponseIssParameterSupported: true,
    usesPkce: true,
    displayName: "Discord",
    authorizationEndpoint: DISCORD_AUTHORIZE_URL,
    tokenEndpoint: DISCORD_TOKEN_URL,
    revocationEndpoint: DISCORD_REVOCATION_URL,
    userInfoEndpoint: DISCORD_USER_URL,
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    defaultScopes: options.scopes ?? ["identify", "email"],
    fetch: options.fetch,
    clock: options.clock,
    mapProfile: ({ profile }) => ({
      subject: typeof profile.id === "string" ? profile.id : "",
      email: typeof profile.email === "string" ? profile.email : undefined,
      emailVerified: profile.verified === true,
      name:
        typeof profile.global_name === "string" && profile.global_name
          ? profile.global_name
          : typeof profile.username === "string"
            ? profile.username
            : undefined,
      picture: avatarUrl(profile),
    }),
  });
}
