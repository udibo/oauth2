import type { SigningAlgorithm } from "../server/signing-keys.ts";

/**
 * OAuth2 client configuration — the minimum surface the framework reads.
 *
 * Only includes fields the framework actually inspects. Users are expected
 * to extend this interface (or the class that implements it) with
 * application-specific fields: display name, client secret hashes, token
 * lifetimes, scope vocabulary, confidentiality flags, rate limits, etc.
 *
 * @example
 * ```ts
 * interface MyClient extends ClientInterface {
 *   name: string;
 *   confidential: boolean;
 *   logoUri: string;
 * }
 * ```
 */
export interface ClientInterface {
  /** Unique client identifier. */
  id: string;
  /**
   * OAuth2 grant type identifiers this client is allowed to use (e.g.
   * `"authorization_code"`, `"client_credentials"`,
   * `"urn:ietf:params:oauth:grant-type:device_code"`). The framework
   * rejects grant-type requests where the identifier is not in this list.
   * When omitted, the client cannot use any grant type.
   */
  grants?: string[];
  /**
   * Allowed redirect URIs for the authorization code flow. An authorization
   * request's `redirect_uri` is authorized by `matchRedirectUri` from
   * `@udibo/oauth2/server`, which compares it against these entries and rejects
   * the request when none authorizes it.
   *
   * An ordinary entry is a **literal**, compared by exact string match (RFC
   * 6749 §3.1.2.3), and an exact match always wins. A literal on a loopback
   * IP host (`127.0.0.1` or `[::1]`) also matches the same URI on any port,
   * for native apps (RFC 8252 §7.3). An entry may instead be a
   * **pattern** — one `*` in the leftmost host label, `https` only, over a
   * single registrable domain (`https://myapp-*.myorg.deno.net/cb`) — so one
   * registration covers the per-deploy hostnames a preview environment
   * produces. `matchRedirectUri` needs `isPublicSuffix` (from
   * `@udibo/oauth2/server/public-suffix`) to decide that last rule: without it
   * every pattern entry is **inert** and only literals match. The list proves
   * the domain is registrable, not that *this* client registered it, so
   * deciding which clients may hold a pattern stays your policy — see
   * `matchRedirectUri` and `checkRedirectUriPattern` for the full rules.
   *
   * An authorization request may omit `redirect_uri` only when the list holds
   * exactly one **literal** entry, which it then uses. With more than one
   * entry, or a single pattern, the request must name its `redirect_uri`.
   * When omitted or empty, no redirect URI is authorized at all.
   *
   * Any entry containing a `*` is read as a pattern, so a literal URI that
   * happens to contain one matches **nothing** unless it also satisfies the
   * pattern rules. That fails closed, but silently: register such a URI in a
   * form without `*`.
   */
  redirectUris?: string[];
  /**
   * Where the authorization server may send the browser after an RP-initiated
   * logout (OpenID Connect RP-Initiated Logout 1.0 §2). A logout request's
   * `post_logout_redirect_uri` is authorized against this list by **exact
   * string match only** — no patterns, no prefix matching. Unlike
   * {@link ClientInterface.redirectUris}, a logout redirect carries no
   * credential and so has no code to steal, but it is still an open redirect
   * wearing your domain, which is a phishing primitive.
   *
   * When omitted or empty, no post-logout redirect is authorized: the logout
   * still ends the session, it just answers directly instead of bouncing the
   * browser onward. That is the safe failure, so a client that never registers
   * one is not broken, only less convenient.
   */
  postLogoutRedirectUris?: string[];
  /**
   * Whether every token request from this client must carry a DPoP proof
   * (RFC 9449 §5.2), so it never receives a bearer token. Needs the
   * authorization server's `dpop` option; a request without a valid proof is
   * refused with `invalid_dpop_proof`.
   */
  dpopBoundAccessTokens?: boolean;
  /**
   * The JWS algorithm this client's ID tokens are signed with, as the OpenID
   * Connect Dynamic Client Registration 1.0 `id_token_signed_response_alg`
   * metadata. The authorization server's signing key provider must hold a
   * current key for it, or the token request fails with `server_error`. When
   * omitted, ID tokens are signed with the provider's default key (ES256 for
   * a provider built from a single generated key).
   */
  idTokenSignedResponseAlg?: SigningAlgorithm;
  /**
   * The JWS algorithm this client's JWT access tokens are signed with.
   * `createJwtAccessTokenGenerator` reads it; the signing key provider must
   * hold a current key for it, or the token request fails with
   * `server_error`. When omitted, access tokens are signed with the
   * provider's default key. Changing it affects only tokens issued afterwards.
   */
  accessTokenSignedResponseAlg?: SigningAlgorithm;
  /**
   * Whether `createJwtAccessTokenGenerator` issues this client signed `at+jwt`
   * access tokens (`"jwt"`, the default) or random opaque ones (`"opaque"`)
   * that resource servers resolve through introspection. Changing it affects
   * only tokens issued afterwards; tokens already issued stay valid until they
   * expire.
   */
  accessTokenFormat?: AccessTokenFormat;
}

/** How a client's access tokens are issued: signed JWTs or opaque strings. */
export type AccessTokenFormat = "jwt" | "opaque";

/** Client credentials from a request. */
export interface ClientCredentials {
  /** Client identifier presented by the request. */
  clientId: string;
  /** Client secret, present only for confidential clients. */
  clientSecret?: string;
}
