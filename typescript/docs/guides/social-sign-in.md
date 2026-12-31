# Social and OIDC sign-in

Add "Continue with Google", "Continue with GitHub", "Sign in with Apple",
"Sign in with Microsoft", "Continue with Discord", any spec-compliant OpenID
Connect provider, or any plain-OAuth2 provider to an app that owns its login.
`@udibo/oauth2/identity/external` drives the redirect dance — CSRF `state`,
PKCE, OIDC nonce, code exchange, id_token validation, profile normalization —
and stops at a verified `ExternalProfile`. What happens next (create a user,
link to an existing one, refuse) is app policy, and it is where every
account-takeover bug in this feature lives, so most of this guide is about that
half.

The library stores **nothing**. The only state between the two legs is a
transient you keep, written to JSON with `storedExternalAuthTransient`.

> **Hand-routed by design.** The `honoIdentityRoutes` factory mounts only the
> password-credential path (`/signup`, `/signin`, password reset, email verify).
> Social is not mounted, because the transient `state`/PKCE custody and the
> account-resolution/linking policy — where the account-takeover bugs live — are
> app policy the factory can't own for you, so you wire the start/callback legs
> in your own routes, as shown below.

## How the pieces fit

| Piece                   | Owned by | Job                                           |
| ----------------------- | -------- | --------------------------------------------- |
| `ExternalProvider`      | library  | wire protocol for one provider                |
| `ExternalAuthFlow`      | library  | `state`, PKCE, nonce, expiry, error surfacing |
| `ExternalAuthTransient` | you      | per-attempt state, in a sealed cookie         |
| identity table          | you      | `(provider, subject)` → user id               |
| linking policy          | you      | what a profile is allowed to do to an account |

## Configure a provider

`@udibo/oauth2/identity/external` ships seven connectors. Pick by what the
provider speaks, not by how popular it is:

| Connector           | Provider shape                                   | Needs                                                                          |
| ------------------- | ------------------------------------------------ | ------------------------------------------------------------------------------ |
| `googleProvider`    | OIDC, fixed issuer                               | client id + secret                                                             |
| `githubProvider`    | plain OAuth2 (no `id_token`)                     | client id + secret                                                             |
| `discordProvider`   | OAuth2 preset with S256 PKCE                      | client id + secret                                                             |
| `appleProvider`     | OIDC-shaped, but a signed-JWT client secret      | Services ID, Team ID, Key ID, `.p8` private key ([below](#sign-in-with-apple)) |
| `microsoftProvider` | OIDC, with one issuer per directory              | client id + secret, and who may sign in ([below](#sign-in-with-microsoft))     |
| `oidcProvider`      | any issuer with a discovery document             | issuer URL, client id, optional secret                                         |
| `oauth2Provider`    | any plain-OAuth2 provider, no discovery, no OIDC | both endpoints, a userinfo endpoint, and a `mapProfile`                        |

`googleProvider`, `githubProvider`, `discordProvider`, `microsoftProvider` and
`oidcProvider` bind each code to its sign-in attempt with S256 PKCE.
`appleProvider` binds each attempt with the OpenID Connect `nonce` instead.

The Google and GitHub presets need only a client id and secret:

```ts
import {
  ExternalAuthFlow,
  githubProvider,
  googleProvider,
} from "@udibo/oauth2/identity/external";

export const google = new ExternalAuthFlow({
  provider: googleProvider({
    clientId: process.env.GOOGLE_CLIENT_ID!,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
  }),
});

export const github = new ExternalAuthFlow({
  provider: githubProvider({
    clientId: process.env.GITHUB_CLIENT_ID!,
    clientSecret: process.env.GITHUB_CLIENT_SECRET!,
  }),
});
```

Anything else that speaks OIDC works through the generic connector, which
resolves its endpoints from the issuer's discovery document:

```ts
import {
  ExternalAuthFlow,
  MemoryDiscoveryCache,
  oidcProvider,
} from "@udibo/oauth2/identity/external";

const discoveryCache = new MemoryDiscoveryCache();

export function acmeFlow(clientSecret: string): ExternalAuthFlow {
  return new ExternalAuthFlow({
    provider: oidcProvider({
      id: "acme",
      displayName: "Acme SSO",
      issuer: "https://sso.acme.example",
      clientId: "my-app",
      clientSecret,
      discoveryCache,
    }),
  });
}
```

Pass a shared `discoveryCache` whenever connectors are rebuilt per request — a
server resolving provider config from a database, for instance — or every
sign-in leg re-fetches the discovery document. Omit `clientSecret` for a public
client; PKCE is on either way.

**Getting the credentials.** Both presets need an OAuth client registered with
the provider. Register exactly the `redirectUri` you pass to `start`: the same
scheme, host, port, path and trailing slash. On GitHub, turn
[wildcard matching](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps#redirect-urls)
off for that URL. It is already on for OAuth apps created before August 3, 2026.
A mismatch on GitHub shows up as a `provider_error` naming
`redirect_uri_mismatch`. The connector refuses a `redirectUri` with a `#`,
even at the very end. Write a hash inside a query value as `%23`.

- **Google** — Google Cloud console → APIs & Services → Credentials → OAuth
  client ID, application type "Web application". Add
  `https://app.example.com/auth/social/google/callback` (plus your localhost
  variant) as an authorized redirect URI. The preset uses
  [discovery](https://developers.google.com/identity/openid-connect/openid-connect)
  at `https://accounts.google.com` with `openid email profile`. For Workspace
  restrictions check the validated `hd` against an allowlist. An email suffix
  or login hint is insufficient. [Google warns](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token)
  that third-party addresses outside Gmail and Workspace can change hands
  even when verified. Require fresh proof before linking those addresses.
- **GitHub** — Settings → Developer settings → OAuth Apps → New OAuth App.
  [Register up to 10 callback URLs](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/creating-an-oauth-app).
  Keep `read:user` and `user:email`. Key on the ID even if the login changes.
  The preset prefers the primary [email](https://docs.github.com/en/rest/users/emails),
  then a verified address, then the first listed. Only the chosen entry’s
  verification counts. The profile fallback is unverified and may be absent.

  GitHub user tokens can expire after eight hours, and new GitHub apps can’t turn
  that off from January 5, 2027. The preset reads the profile once during the
  callback, then discards the access and refresh tokens, so sign-in never needs to
  refresh them. Your app’s session has its own lifetime and doesn’t end when
  GitHub’s token does.

  GitHub.com rejects callback URLs with a fragment from February 1, 2027. If yours
  has one, register the URL without it, then change the URL your app sends.

- **Generic OIDC** — whatever the provider's console calls a confidential
  client; you need a trusted HTTPS [issuer](https://openid.net/specs/openid-connect-discovery-1_0.html),
  a distinct provider ID, client ID and secret. Keep `openid` and request
  `profile email` as needed. Pin endpoints through trusted discovery.

Register the localhost callbacks separately rather than pointing production
credentials at a development host.

### Sign in with Apple

[Associate the Services ID](https://developer.apple.com/help/account/configure-app-capabilities/configure-sign-in-with-apple-for-the-web/)
with the primary App ID. Register the domain and HTTPS return URL. Apple
[excludes](https://developer.apple.com/documentation/signinwithapple/configuring-your-webpage-for-sign-in-with-apple)
localhost, IP addresses and fragments.

Apple is OpenID-Connect-shaped but does not fit `oidcProvider`, which is why it
has its own connector. Three things are different, and all three are handled for
you:

- **The client secret is a signed ES256 JWT, not a string.** Apple wants a
  short-lived JWT signed with a `.p8` key you download once. `appleProvider`
  builds and caches it (`generateAppleClientSecret` /
  `createAppleClientSecretFactory` are exported if you need one directly), with
  a default lifetime of ~180 days under Apple's 6-month cap
  (`APPLE_CLIENT_SECRET_MAX_TTL_SECONDS`). No `openssl` step, no cron job to
  rotate a string, no dependency — Web Crypto signs it.
- **The client authenticates in the token body** (`client_secret_post`), not
  with a Basic header.
- **`response_mode=form_post` is required** whenever a profile scope is
  requested, so Apple returns to your `redirect_uri` with a **POST**, not a GET.
  Your callback route must accept `POST` and read `code` / `state` from the form
  body. This is the single most common way an Apple integration fails.

```ts
import {
  appleProvider,
  ExternalAuthFlow,
} from "@udibo/oauth2/identity/external";

export const apple = new ExternalAuthFlow({
  provider: appleProvider({
    clientId: process.env.APPLE_SERVICES_ID!,
    teamId: process.env.APPLE_TEAM_ID!,
    keyId: process.env.APPLE_KEY_ID!,
    privateKey: process.env.APPLE_PRIVATE_KEY!,
  }),
});
```

Four values, from three places in the Apple Developer console: the **Services
ID** (Certificates, Identifiers & Profiles → Identifiers, of type "Services IDs"
— _not_ your app's bundle id) is the `clientId`; the **Team ID** is top-right on
the membership page; the **Key ID** and the `.p8` file come from Keys → a key
with "Sign in with Apple" enabled. Apple lets you
[download the `.p8` once](https://developer.apple.com/help/account/keys/create-a-private-key/),
so store its contents as a secret. `appleProvider` needs a P-256 key in PKCS#8
form. Both the full `-----BEGIN PRIVATE KEY-----` block and the bare base64 body are accepted.

The connector verifies the returned `id_token`'s signature against Apple's
published JWKS and checks `iss`, `aud`, `azp`, `exp` and the `nonce` before
trusting any claim. Generic `oidcProvider` has a different validation boundary,
described below. Two Apple-specific facts about the profile that reaches your
code:

- **The user's name arrives once, and never in the `id_token`.** Apple puts it
  in the `form_post` body's `user` field on the _first_ authorization only. The
  connector returns what the `id_token` carries (subject, email), so capturing
  the name is your callback route's job — it is the only code that sees the form
  body. Miss it and it is gone; Apple will not send it again.
- **Check the profile’s verification flag for private relay too.**
  [Apple relay addresses](https://developer.apple.com/news/?id=1ptvdtcm) can end
  in `@private.icloud.com` or `@privaterelay.appleid.com`. Neither suffix proves ownership.
  [Register sending domains](https://developer.apple.com/help/account/configure-app-capabilities/configure-private-email-relay-service/)
  and authenticate with SPF or DKIM. Users can turn forwarding off.
  The raw claims, including `is_private_email`, stay on `profile.raw`.

### Sign in with Microsoft

`microsoftProvider` signs in any Microsoft account. Set `audience` to who may
sign in:

- `"common"`: any work, school or personal account.
- `"organizations"`: any work or school account.
- a directory ID, such as `"72f988bf-86f1-41af-91ab-2d7cd011db47"`: accounts in
  that Microsoft Entra directory only.

```ts
import {
  ExternalAuthFlow,
  microsoftProvider,
} from "@udibo/oauth2/identity/external";

export const microsoft = new ExternalAuthFlow({
  provider: microsoftProvider({
    clientId: process.env.MICROSOFT_CLIENT_ID!,
    clientSecret: process.env.MICROSOFT_CLIENT_SECRET!,
    audience: "common",
  }),
});
```

In the Microsoft Entra admin center, go to App registrations → New
registration. Choose the supported account types that match `audience`, and add
your callback as a **Web** redirect URI. The client secret is the secret's
**value**, not its ID, and it expires, so note the date.

`oidcProvider` cannot do this. Microsoft's shared discovery documents name a
template, `https://login.microsoftonline.com/{tenantid}/v2.0`, instead of an
issuer. `microsoftProvider` fills it in from the ID token's `tid` claim,
requires `iss` to match, and requires the key that signed the token to be
published for that issuer.

- **`subject` is the directory ID and the user's object ID**
  (`<tid>:<oid>`). Microsoft's `sub` changes with every app registration, so
  keying on it would lose every linked account when you replace yours.
- **`emailVerified` is always `false`.** Microsoft warns that
  tenant administrators, and sometimes users,
  [can control the `email` claim](https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation#validate-the-subject).
  It could name one of your customers' addresses, so prove the address yourself
  before you link an account by it. Microsoft's optional
  `xms_edov` claim describes the address's domain, not the mailbox. The
  connector leaves it on `profile.raw` and does not trust it.
- **Keep the `openid` and `profile` scopes.** Without `profile` Microsoft leaves
  out `oid`, and the sign-in is refused.

The connector covers Microsoft's global cloud, not its national clouds.

### Discord, and other plain-OAuth2 providers

Register the Web redirect in the [Discord Developer Portal](https://discord.com/developers/applications).
Use `discordProvider` from version 0.133.1 or later. Pass the complete callback
to the flow, including `iss`. The preset requires [Discord’s exact issuer](https://docs.discord.com/developers/topics/oauth2#issuer-identification)
`https://discord.com` before it exchanges the code. It binds the code to the
attempt with S256 PKCE. Keep codes out of logs and referrers.

The default scopes are `identify` and `email`. The subject is the stable ID
from [GET /users/@me](https://docs.discord.com/developers/resources/user).
The address is optional. Only Boolean `verified: true` marks it verified.
The global display name and username can change.

```ts
import { ExternalAuthFlow, discordProvider } from "@udibo/oauth2/identity/external";

export const discord = new ExternalAuthFlow({
  provider: discordProvider({
    clientId: process.env.DISCORD_CLIENT_ID!,
    clientSecret: process.env.DISCORD_CLIENT_SECRET!,
  }),
});
```

Anything else that speaks plain OAuth2 gets the same treatment through
`oauth2Provider` directly. You supply the endpoints and a `mapProfile` that
turns the provider's userinfo payload into an `ExternalProfile`; the connector
runs the exchange, fetches the profile with the bearer
token, and hands it to your mapper:

```ts
import {
  ExternalAuthFlow,
  oauth2Provider,
} from "@udibo/oauth2/identity/external";

export const twitch = new ExternalAuthFlow({
  provider: oauth2Provider({
    id: "twitch",
    displayName: "Twitch",
    authorizationEndpoint: "https://id.twitch.tv/oauth2/authorize",
    tokenEndpoint: "https://id.twitch.tv/oauth2/token",
    userInfoEndpoint: "https://id.twitch.tv/oauth2/userinfo",
    clientId: process.env.TWITCH_CLIENT_ID!,
    clientSecret: process.env.TWITCH_CLIENT_SECRET!,
    defaultScopes: ["openid", "user:read:email"],
    usesPkce: true,
    mapProfile: ({ profile }) => ({ subject: String(profile.sub) }),
  }),
});
```

`mapProfile` is a trigger point with a sharp edge: a missing or empty `subject`
in what you **return** surfaces as `provider_error`, but a mapper that
**throws** surfaces raw. Return, don't throw. `usesPkce` defaults to `false`
because many plain-OAuth2 providers reject the parameters — turn it on when the
provider supports S256, as Twitch does. The client id and secret travel in the
token request's body; set `tokenEndpointAuthMethod: "client_secret_basic"` for a
provider that wants them in an HTTP Basic header, as X does for apps that hold a
secret. `oidcProvider` takes the same option and starts from Basic. `authorizationParams` adds fixed extras
to the authorize URL (an `audience`, a tenant hint); the protocol params —
`state`, `redirect_uri`, `client_id`, `scope`, `response_type`, and the PKCE
pair — are written after it, so a same-named key in config can never replace the
flow's CSRF `state` or downgrade PKCE. When the provider sends `iss` in its
callback (RFC 9207), set `issuer` to its issuer identifier so a callback from
another provider is refused before the code is redeemed, and set
`authorizationResponseIssParameterSupported: true` as well when it always sends
one.

**The OIDC, Google, Apple, Microsoft, GitHub, Discord and configured
`oauth2Provider` connectors check the callback's `iss`** (RFC 9207) before they redeem the code, so a
response from one provider is not accepted at another provider's callback.
Generic `oidcProvider` and Google compare it with the discovered issuer and
require it when discovery advertises
`authorization_response_iss_parameter_supported`; Apple compares it with
`https://appleid.apple.com`; Microsoft also requires it only
when its discovery document advertises that parameter, and one that is present
must name a directory that `audience` allows and match the ID token; GitHub
compares it with `https://github.com` when present; Discord requires
`https://discord.com`; `oauth2Provider`
compares it with `issuer` when you configure one. A refused callback is
`invalid_callback`.

**Every OIDC connector verifies the ID token.** Apple, Google, Microsoft and
generic `oidcProvider` verify its signature against the provider's JWKS (ES256
or RS256; Apple RS256 only) and refuse an unsecured token or one they cannot
verify. They then check issuer, audience, applicable authorized party, nonce,
`at_hash` when present, and `exp`, `nbf` and `iat` with 120 seconds of clock
tolerance (`clockToleranceSeconds`). Generic OIDC rejects insecure non-loopback
endpoints and provider-fetch redirects.

**UserInfo and the ID token.** Microsoft's UserInfo is never called. When
another provider has a UserInfo endpoint, its claims are merged over the ID
token's, except the protocol claims. A UserInfo response for another `sub`
refuses the sign-in. `email` and `emailVerified` always come from the same
source: a UserInfo address wins, and is verified only if UserInfo itself says
`email_verified: true`.

Plain OAuth2 connectors obtain profiles through authenticated provider API
requests. In either case, the provider must be trusted for the identities it
asserts. A verified email flag alone does not make an arbitrary provider
trusted.

## The two routes

`start` builds the provider URL and hands back the transient. Persist it in
the form `storedExternalAuthTransient` writes, since its PKCE verifier is a
`Secret` that `JSON.stringify` turns into a placeholder, and redirect:

```ts
import {
  type ExternalAuthFlow,
  storedExternalAuthTransient,
} from "@udibo/oauth2/identity/external";

export async function beginSignIn(
  flow: ExternalAuthFlow,
  origin: string,
  seal: (value: unknown) => Promise<string>,
  formPost = false,
): Promise<Response> {
  const { url, transient } = await flow.start({
    redirectUri: `${origin}/auth/social/${flow.provider.id}/callback`,
  });
  return new Response(null, {
    status: 302,
    headers: {
      location: url,
      "set-cookie": `social_transient=${await seal({
        transient: storedExternalAuthTransient(transient),
      })}; ` +
        `Path=/auth/social; HttpOnly; Secure; SameSite=${
          formPost ? "None" : "Lax"
        }; Max-Age=600`,
    },
  });
}
```

For Apple, call `beginSignIn` with `formPost: true`, because its callback is a
cross-site form POST. That transient cookie needs `SameSite=None; Secure`. Other
redirect-based connectors use `SameSite=Lax`. This choice belongs to the
configured provider, never to a browser-supplied parameter.

The callback must read and unseal the browser's transient cookie, reject a
missing or invalid value, and clear it before finishing the attempt. Accept form
POSTs only for providers configured to use them, require the form content type,
and apply a request-body size limit. Validate the transient even though Apple's
POST cannot pass an ordinary same-origin form guard.

`finish` validates state and provider binding, then returns the normalized
profile:

```ts
import {
  type ExternalAuthFlow,
  type ExternalProfile,
  restoreExternalAuthTransient,
  type StoredExternalAuthTransient,
} from "@udibo/oauth2/identity/external";

export async function completeSignIn(
  flow: ExternalAuthFlow,
  request: Request,
  unsealed: { transient: StoredExternalAuthTransient },
): Promise<ExternalProfile> {
  const params = request.method === "POST"
    ? new URLSearchParams(await request.text())
    : new URL(request.url).searchParams;
  return await flow.finish({
    params,
    transient: restoreExternalAuthTransient(unsealed.transient),
  });
}
```

Between those two calls the flow has enforced the transient's max age (10
minutes by default, `maxTransientAgeMs`), compared `state` in constant time,
surfaced any provider `error` parameter, exchanged the code, and — for OIDC
providers — validated the id_token's `iss`, `aud`, `azp`, `exp`, and `nonce`.
Route each provider's callback to the flow built with _that_ provider; a
mismatched transient is rejected as a `configuration` error rather than silently
trusted.

## Transient custody

The transient holds the `state`, the PKCE verifier, and the nonce. It is not a
credential, but it is the CSRF defense, so treat the cookie carrying it as one:

- **Sealed, not plaintext.** `sealJson`/`unsealJson` from `@udibo/oauth2/crypto`
  over a server-held key is enough; a readable transient lets an attacker craft
  a matching `state`.
- **`HttpOnly`, `Secure`, and path-scoped** to the callback. Use `SameSite=Lax`
  for redirects and `SameSite=None` for Apple's form POST.
- **Short-lived.** Give the cookie a `Max-Age` no longer than
  `maxTransientAgeMs`, so the browser drops it around when the flow would reject
  it anyway.
- **One-shot.** Clear it at the top of the callback, before any branch can
  return. A transient that survives its callback is a replayable attempt.

A session works too if you already have one for anonymous visitors, but a cookie
keeps the sign-in flow stateless and is what the flow's design assumes.

## Resolving the profile to an account

`ExternalProfile` carries `provider`, `subject`, `email`, `emailVerified`, some
display fields, and the provider's `raw` claims. Two rules govern what you do
with it.

**Key identities by `(provider, subject)`, never by email.** `subject` is the
provider's stable id (OIDC `sub`, GitHub user id, Microsoft directory and object
ID). Email addresses change, get reassigned inside a company domain, and — from
a provider you don't control — are simply a string the provider chose to send
you. Store a separate identities table so one user can hold several sign-in
methods.

**Treat `emailVerified: false` as attacker-controlled input.** It is `false`
unless the provider positively asserted verification (`email_verified: true`,
or GitHub's flag on the chosen primary address). From Microsoft it is always
`false`.

Which gives three branches:

```ts
import type { ExternalProfile } from "@udibo/oauth2/identity/external";

export type Resolution =
  | { action: "sign_in"; userId: string }
  | { action: "auto_link"; userId: string }
  | { action: "create" }
  | { action: "verify_first" };

export async function resolveProfile(
  profile: ExternalProfile,
  store: {
    findIdentity(
      provider: string,
      subject: string,
    ): Promise<{ userId: string } | null>;
    findUserByEmail(
      email: string,
    ): Promise<{ id: string; emailVerified: boolean } | null>;
  },
): Promise<Resolution> {
  const identity = await store.findIdentity(profile.provider, profile.subject);
  if (identity) return { action: "sign_in", userId: identity.userId };

  const collision = profile.email
    ? await store.findUserByEmail(profile.email)
    : null;
  if (!collision) return { action: "create" };

  if (!profile.emailVerified || !collision.emailVerified) {
    return { action: "verify_first" };
  }
  return { action: "auto_link", userId: collision.id };
}
```

The `verify_first` branch is the one that matters. Auto-linking on an
**unverified** address on either side is an account takeover: anyone who can
make a provider assert `victim@example.com` inherits the victim's account
without presenting a credential. When either side is unverified, refuse the
sign-in and tell the user to sign in with their existing method and connect the
provider from their account settings — an explicitly initiated link, from an
authenticated session, is safe where an implicit one is not.

Some further hardening the branches don't show:

- **Insert the identity row under a unique constraint** on `(provider, subject)`
  and handle the `409` by re-reading the winner. Two concurrent first-time
  callbacks otherwise create two users.
- **Notify the account owner whenever a sign-in method is attached**,
  auto-linked or not. It is the only signal a user gets that a new key to their
  account exists.
- **Start user-initiated linking from a same-origin POST**, not a GET. A GET
  link-start can be laundered cross-site into a forced-linking attack (RFC 6819
  §4.4.1.13); a cross-site POST carries no cookie under `SameSite=Lax`.
- **Refuse to link from an impersonated or elevated support session.** A link
  outlives the session that created it.

## Keep access to a connected account

Signing someone in never hands you the provider's tokens. When your app has to
call the provider's API for a person, such as reading their calendar, connect
the account on a separate visit and ask only for the scopes that work needs. A
sign-in then never waits on access the person may not want to give.

Build the flow as before, and finish it with `finishConnection`. It makes the
same checks as `finish` and returns the tokens beside the profile:

```ts
import {
  type ExternalAuthTransient,
  ExternalAuthFlow,
  googleProvider,
} from "@udibo/oauth2/identity/external";

const provider = googleProvider({
  clientId: process.env.GOOGLE_CLIENT_ID!,
  clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
  accessType: "offline",
});
const connections = new ExternalAuthFlow({ provider });

export function startConnection() {
  return connections.start({
    redirectUri: "https://app.example.com/connections/google/callback",
    scopes: ["openid", "https://www.googleapis.com/auth/calendar.readonly"],
    prompt: "consent",
  });
}

export async function finishConnection(
  params: URLSearchParams,
  transient: ExternalAuthTransient,
) {
  const { profile, tokens } = await connections.finishConnection({
    params,
    transient,
  });
  return {
    subject: profile.subject,
    accessToken: tokens.accessToken.expose(),
    refreshToken: tokens.refreshToken?.expose(),
    expiresAtMs: tokens.accessTokenExpiresAtMs,
    scopes: tokens.scopes,
  };
}
```

Encrypt both tokens before you store them, and never send either to the
browser. Start and finish a connection only for a signed-in person, and check
that the same person comes back.

When the access token expires, refresh it:

```ts
import { Secret } from "@udibo/oauth2/server";
import { googleProvider } from "@udibo/oauth2/identity/external";

declare const connection: { refreshToken: string };
declare function saveConnection(change: {
  accessToken: string;
  refreshToken: string;
  expiresAtMs?: number;
}): Promise<void>;
declare function markDisconnected(): Promise<void>;

const provider = googleProvider({
  clientId: process.env.GOOGLE_CLIENT_ID!,
  clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
});

const tokens = await provider.refreshTokens(
  new Secret(connection.refreshToken),
);
if (tokens) {
  await saveConnection({
    accessToken: tokens.accessToken.expose(),
    refreshToken: tokens.refreshToken?.expose() ?? connection.refreshToken,
    expiresAtMs: tokens.accessTokenExpiresAtMs,
  });
} else {
  await markDisconnected();
}
```

- `null` means the provider ended the connection, so ask the person to connect
  again. An `ExternalAuthError` means the refresh failed but the refresh token
  may still work: keep it and try later.
- Some providers replace the refresh token each time. Run one refresh at a time
  for a connection, and save the new token before you use the new access token.
- When the person disconnects, call `provider.revokeTokens(tokens)`, then delete
  your copy. If it throws, try a few more times and delete your copy anyway. It
  answers `false` when the provider has no way to revoke. In both cases, tell the
  person to remove your app in their account at the provider.
- Revoking may leave the access token working until it expires.

| Provider  | To get a refresh token                         | What revoking does                                                |
| --------- | ---------------------------------------------- | ----------------------------------------------------------------- |
| Google    | `accessType: "offline"`, `prompt: "consent"`   | Google may end every token your app holds for the person |
| GitHub    | Use a GitHub App with expiring user tokens     | Ends that one access token, so refresh first if it has expired    |
| Discord | Nothing: Discord always sends one | Discord ends every token of that authorization |
| Microsoft | Add the `offline_access` scope                 | Nothing: `revokeTokens` answers `false`                           |
| OpenID    | Usually the `offline_access` scope             | Calls the discovered `revocation_endpoint`; `false` without one   |
| OAuth 2.0 | Up to the provider                             | Calls the `revocationEndpoint` you set; `false` without one       |

`appleProvider` can't hold a connection.

## Trust configured providers

Configure provider endpoints in trusted application code or deployment settings.
Do not let a sign-in request choose an issuer, profile endpoint, or automatic
account-linking policy. Only enable automatic linking for providers your app
trusts to verify that address; otherwise require the user to authenticate with
an existing method before linking.

## When it goes wrong

Every failure is an `ExternalAuthError` whose message names the provider, what
failed, and the likely fix. Switch on `code` to decide who the failure belongs
to:

```ts
import { isExternalAuthError } from "@udibo/oauth2/identity/external";

export function describeFailure(error: unknown): string {
  if (!isExternalAuthError(error)) throw error;
  switch (error.code) {
    case "configuration":
      console.error("[social] miswired provider:", error.message);
      return "Sign-in with that provider is unavailable right now.";
    case "provider_error":
    case "invalid_callback":
    case "state_mismatch":
    case "transient_expired":
    case "nonce_mismatch":
      return "That sign-in attempt didn't complete. Please try again.";
  }
}
```

`configuration` is a deploy-time bug — alert an operator, because retrying will
not help. The other five are per-attempt failures: log the detail server-side
and show the user one flat "try again". Don't echo the provider's error text
into your UI; `access_denied` (the user pressed Cancel) and
`redirect_uri_mismatch` (your registration is wrong) both arrive as
`provider_error`, and only one of them is the user's business.

## Rendering the buttons

The prebuilt sign-in and sign-up forms render a social section automatically
when you pass `socialProviders`. Use `socialHref` so each button is a full-page
navigation to your start route — a `fetch` can't follow the provider's redirect:

```tsx
import { SignInForm } from "@udibo/oauth2/react/components";

const providers = [
  { id: "google", name: "Google" },
  { id: "github", name: "GitHub" },
];

export function SignIn() {
  return (
    <SignInForm
      socialProviders={providers}
      socialHref={(provider) => `/auth/social/${provider.id}`}
      onSubmit={async (values) => {
        const res = await fetch("/auth/sign-in", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(values),
        });
        if (!res.ok) return { error: "Those credentials didn't work." };
      }}
    />
  );
}
```

Pass `iconSlot` on a provider to render a logo before the label, and
`classNames.socialButton` to theme them.

## Security checklist

Before going live:

- [ ] **Redirect URIs are registered exactly**, per environment, and production
      credentials never point at a development host.
- [ ] **The transient cookie is sealed, `HttpOnly`, `Secure`, has the
      appropriate SameSite setting, path-scoped, short-lived, and cleared at the
      top of the callback.**
- [ ] **Identities are keyed by `(provider, subject)`** under a unique
      constraint, never by email.
- [ ] **Auto-link requires `emailVerified` on both sides**; anything else falls
      through to verify-first.
- [ ] **User-initiated linking is a same-origin POST from an authenticated,
      non-impersonated session**, and the owner is notified on every link.
- [ ] **Provider configuration is trusted application configuration**; users
      cannot supply arbitrary issuers or linking rules.
- [ ] **The MFA gate runs before the session is minted** — see
      [add-mfa.md](add-mfa.md#the-challenge-one-gate-every-sign-in-path) — and
      the user is re-resolved for a disabled account.
- [ ] **`configuration` errors alert an operator**; the rest show one flat
      message and log the detail server-side.
