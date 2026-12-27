/**
 * Authorization Code grant type implementation with PKCE support.
 * RFC 6749 Section 4.1 and RFC 7636.
 * @module
 */

import { isSecretPlaceholder, Secret } from "../../models/secret.ts";
import { isPast } from "../../utils/_expiry.ts";
import type { AnyOAuth2Types, OAuth2Types } from "../../models/types.ts";
import type {
  AuthorizationCodeTokenStore,
  ResourcePolicy,
} from "../services/token.ts";
import type { AuthorizationCode } from "../../models/authorization-code.ts";
import type { AuthenticationContext } from "../../models/authentication.ts";
import { snapshotAuthenticationContext } from "../../utils/authentication-context.ts";
import type { Client } from "../../models/client.ts";
import type { ActorClaim, Token } from "../../models/token.ts";
import { copyActor, sameActor } from "../_actor.ts";
import { Scope } from "../../models/scope.ts";
import {
  InvalidClientError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidTargetError,
  type OAuth2Error,
  ServerError,
} from "../../errors.ts";
import type { ChallengeMethod, ChallengeMethods } from "../../utils/pkce.ts";
import {
  challengeMethods as defaultChallengeMethods,
  getChallengeMethod,
  validateCodeVerifier,
} from "../../utils/pkce.ts";
import {
  assertStoredResource,
  resourceIndicatorOf,
} from "../_resource-indicator.ts";
import {
  type AuthenticatedClient,
  authenticateClientCredentials,
  extractClientCredentials,
} from "../client-authentication.ts";
import { sha256Hash } from "../utils/hash.ts";
import type { ClientService } from "../services/client.ts";
import { fixedAnswer } from "../_fixed-answer.ts";
import { assertCodeChallenge } from "../_code-challenge.ts";
import type { AuthorizationCodeService } from "../services/authorization-code.ts";
import type { AccessTokenExtensions } from "../services/token.ts";
import type { Clock } from "../../utils/clock.ts";
import {
  acceptScope,
  bindingExtensions,
  generateToken,
  type GrantServiceRequirements,
  grantServiceRequirements,
  settleCodeExchange,
  type Grant,
  type GrantOptions,
  type GrantServices,
  grantSettings,
  type TokenRequest,
  type TokenRequestBinding,
} from "./grant.ts";

/** Services required by the authorization code grant. */
export interface AuthorizationCodeGrantServices<
  App extends OAuth2Types,
> extends GrantServices<App> {
  /** Issues tokens and exchanges a code for its token in one atomic step. */
  tokenService: AuthorizationCodeTokenStore<App>;
  /** Generates, stores, and looks up authorization codes for the exchange. */
  authorizationCodeService: AuthorizationCodeService<App>;
}

/**
 * What the authorization code grant observed when a code that already issued
 * tokens was presented again. Passed to
 * {@link AuthorizationCodeGrantOptions.onCodeReuse}.
 */
export interface CodeReuseEvent<C extends Client> {
  /**
   * The SHA-256 digest of the replayed code, as lowercase hex — the value a
   * store that hashes codes keys them on, so it correlates without recording
   * the code itself.
   */
  codeHash: string;
  /**
   * The client that presented the code. It is the code's own client only when
   * the token service's `revokeCode` honors its `client` argument. A public
   * client, or any client the grant looks up by id because
   * `requireClientAuthentication` is `false`, is named by `client_id` alone;
   * its replay revokes, and so reaches this event, only when it presented the
   * `code_verifier` that redeemed the code and `revokeCode` honors its
   * `codeVerifierHash` argument.
   */
  client: C;
}

/**
 * Options for configuring the authorization code grant.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-4.1
 * @see https://datatracker.ietf.org/doc/html/rfc7636
 */
export interface AuthorizationCodeGrantOptions<
  App extends OAuth2Types,
> extends GrantOptions {
  /** Whether to issue a refresh token with the access token. Defaults to `true`. */
  allowRefreshToken?: boolean;
  /** Custom PKCE challenge methods. Defaults to S256 only. */
  challengeMethods?: ChallengeMethods;
  /**
   * Whether to require PKCE for all authorization requests.
   *
   * Per OAuth 2.1 and security best practices, PKCE is required for all OAuth
   * clients, including confidential clients. Defaults to `true`; set it to
   * `false` only for confidential OpenID Connect clients that send a nonce
   * and verify it in the ID token before using any returned tokens.
   *
   * @default true
   * @see https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1#section-7.5.2
   */
  requirePKCE?: boolean;
  /**
   * Whether a client that presents a `code_verifier` must still authenticate
   * with its client credentials.
   *
   * PKCE proves the token request comes from the same party that started the
   * authorization request; it says nothing about *which client* that party is.
   * OAuth 2.1 and RFC 7636 both treat PKCE as additional to client
   * authentication, never a replacement for it, so a confidential client's
   * secret is still required on this grant.
   *
   * Defaults to `true`: confidential clients authenticate alongside PKCE, and
   * a public client authenticates by `client_id` alone — one that attaches a
   * `client_secret` it was never issued is refused, as on every other grant.
   * Setting `false` explicitly enables legacy behavior where PKCE replaces
   * client credentials: a request carrying a `code_verifier` is looked up by
   * id, so a presented secret is not checked at all. Use that opt-out only for
   * an integration that requires it.
   *
   * @default true
   * @see https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1#section-4.1.3
   * @see https://datatracker.ietf.org/doc/html/rfc7636#section-4.5
   * @see https://datatracker.ietf.org/doc/html/rfc9700#section-2.1.1
   */
  requireClientAuthentication?: boolean;
  /**
   * Called when a code that already issued tokens is presented again and the
   * token service's `revokeCode` revoked those tokens — record it as a
   * security event. A `revokeCode` that honors its `client` argument revokes
   * nothing, and so does not fire this, for a client other than the code's
   * own; {@linkcode CodeReuseEvent.client} says who that excludes. A client
   * that did not authenticate with its secret fires it only by presenting the
   * `code_verifier` that redeemed the code.
   *
   * Trigger point `code-reuse` (see `docs/extension-points.md`).
   * Fire-and-forget: it is awaited, but a throw is caught and logged, never
   * rethrown, so a failing security-logging hook cannot change the
   * client-facing `invalid_grant` a replayed code always yields.
   */
  onCodeReuse?: (event: CodeReuseEvent<App["client"]>) => void | Promise<void>;
  /**
   * Opts this grant into single-resource indicators (RFC 8707), each decided
   * by this policy. Omit it to leave `resource` an ignored extension
   * parameter.
   *
   * With a policy, the authorization endpoint reads zero or one `resource` (an
   * absolute URI without a fragment, kept exactly as spelled), asks the
   * policy whether it may be bound for the signed-in user and the consented
   * scope, and stores the accepted value
   * with the code. The token request may then repeat that exact value or omit
   * it; any other value is `invalid_target`, and the code is consumed as on
   * any failed exchange. The access and refresh tokens issued are bound to
   * the stored resource, and a code issued without one yields unbound tokens.
   *
   * Requires an authorization code store that round-trips
   * {@linkcode AuthorizationCode.resource}, and a token store that
   * round-trips {@linkcode Token.resource}; the grant refuses to issue a code
   * or token whose store loses the binding. Enable `resourceIndicators` on the
   * {@linkcode RefreshTokenGrant} as well, or refreshing a bound token is
   * refused with `invalid_target`.
   *
   * @see https://www.rfc-editor.org/rfc/rfc8707.html
   */
  resourceIndicators?: ResourcePolicy<App>;
}

interface CodeReplay<C extends Client> {
  code: string;
  client: AuthenticatedClient<C>;
  codeVerifier: string | undefined;
}

/** Options for generating an authorization code. */
export interface GenerateAuthorizationCodeOptions<App extends OAuth2Types> {
  /** Verified event to capture on this code, supplied by authentication policy. */
  authenticationContext?: AuthenticationContext;
  /** The client the code is issued to. */
  client: App["client"];
  /** The resource owner the code authorizes. */
  user: App["user"];
  /** The scope to bind to the code. */
  scope?: Scope | null;
  /** Redirect URI to bind to the code; must match again at the token exchange. */
  redirectUri?: string | null;
  /** PKCE `code_challenge` to bind to the code (RFC 7636). */
  challenge?: string | null;
  /** PKCE `code_challenge_method` (e.g. `S256`). Defaults to `S256`. */
  challengeMethod?: string | null;
  /** OIDC nonce to bind to the code (echoed into the id_token). */
  nonce?: string | null;
  /**
   * Exact resource URI (RFC 8707) the resource policy accepted, to bind to the
   * code and to the tokens issued from it. Only a grant with
   * {@linkcode AuthorizationCodeGrantOptions.resourceIndicators} enabled
   * accepts one.
   */
  resource?: string | null;
  /** SHA-256 JWK thumbprint required at redemption (RFC 9449 §10). */
  dpopJkt?: string;
  /**
   * The RFC 8693 actor acting for `user`, to record on the code and name in
   * the access token's `act`. A token with an actor gets no refresh token.
   */
  actor?: ActorClaim | null;
}

/** The implementation behind {@linkcode AuthorizationCodeGrant}. */
class AuthorizationCodeGrantClass<
  // oxlint-disable-next-line typescript/no-explicit-any
  App extends OAuth2Types = any,
  // oxlint-disable-next-line typescript/no-explicit-any
> implements Grant<App, AuthorizationCodeGrantServices<App>> {
  /** Whether tokens with a user are issued a refresh token. */
  readonly allowRefreshToken: boolean;
  /** Time source for expiry checks. */
  readonly clock: Clock;
  /** The OAuth2 grant type: `authorization_code`. */
  readonly grantType = "authorization_code";
  /** The code records an end-user authentication, so an id_token may follow. */
  readonly issuesIdToken = true;
  /** The service methods this grant calls; see {@linkcode Grant.requiredServices}. */
  readonly requiredServices: GrantServiceRequirements;
  /** The parameters this grant reads once. */
  readonly singletonParameters: readonly string[] = [
    "code",
    "redirect_uri",
    "code_verifier",
  ];
  /** The PKCE challenge methods this grant accepts. Defaults to `S256` only. */
  challengeMethods: ChallengeMethods;
  /**
   * Whether PKCE is required for all authorization requests.
   * @see https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1#section-7.5.2
   */
  requirePKCE: boolean;
  /**
   * Whether a client presenting a `code_verifier` must still authenticate with
   * its client credentials. Defaults to `true`.
   * @see https://datatracker.ietf.org/doc/html/rfc7636#section-4.5
   */
  requireClientAuthentication: boolean;
  /**
   * The policy deciding the RFC 8707 resource bound to each code, or
   * `undefined` when resource indicators are off. See
   * {@linkcode AuthorizationCodeGrantOptions.resourceIndicators}.
   */
  readonly resourcePolicy: ResourcePolicy<App> | undefined;
  readonly #onCodeReuse?: (
    event: CodeReuseEvent<App["client"]>,
  ) => void | Promise<void>;

  /** Creates the grant from its {@linkcode AuthorizationCodeGrantOptions}. */
  constructor(options: AuthorizationCodeGrantOptions<App> = {}) {
    const settings = grantSettings(options, true);
    this.allowRefreshToken = settings.allowRefreshToken;
    this.requiredServices = grantServiceRequirements(this.allowRefreshToken, {
      authorizationCodeService: [
        "expiresAt",
        "generateCode",
        "get",
        "revoke",
        "save",
      ],
      clientService: ["get"],
      tokenService: ["exchangeCode", "revokeCode"],
    });
    this.clock = settings.clock;
    this.challengeMethods = options.challengeMethods ?? defaultChallengeMethods;
    this.requirePKCE = options.requirePKCE ?? true;
    this.requireClientAuthentication =
      options.requireClientAuthentication ?? true;
    this.#onCodeReuse = options.onCodeReuse;
    this.resourcePolicy = options.resourceIndicators;
  }

  /**
   * Gets a client by ID without authentication.
   *
   * @throws {InvalidClientError} When no client has the id, or the client
   *   service refuses with an OAuth2 error below 500.
   * @throws {ServerError} When the client service fails any other way.
   */
  async getClient(
    clientId: string,
    clientService: ClientService<App>,
  ): Promise<App["client"]> {
    const client = (await fixedAnswer(() => clientService.get(clientId)))
      ?.value;
    if (!client) {
      throw new InvalidClientError("client not found");
    }
    return client;
  }

  /**
   * Authenticates a client from a request.
   *
   * Confidential clients authenticate with their registered secret by default,
   * including when they send a `code_verifier`. Setting
   * {@linkcode requireClientAuthentication} to `false` makes a request carrying
   * a `code_verifier` look up the client by id without authenticating it.
   *
   * @throws {InvalidClientError} When the client is unknown or its credentials do not authenticate it.
   */
  async authenticateClient(
    { request, body }: TokenRequest,
    services: AuthorizationCodeGrantServices<App>,
  ): Promise<AuthenticatedClient<App["client"]>> {
    const { clientService } = services;
    const credentials = extractClientCredentials(request, body);

    const codeVerifier = body.get("code_verifier");
    if (
      typeof codeVerifier === "string" &&
      codeVerifier !== "" &&
      !this.requireClientAuthentication
    ) {
      const client = (
        await fixedAnswer(() => clientService.get(credentials.clientId))
      )?.value;
      if (!client) {
        throw new InvalidClientError("client authentication failed");
      }
      return { client, method: "none" };
    }

    return await authenticateClientCredentials(credentials, clientService);
  }

  /**
   * Resolves an allowed challenge method by name, defaulting to `S256`.
   *
   * Only names {@linkcode challengeMethods} holds as its own callable
   * properties resolve, so a client cannot reach an inherited
   * `Object.prototype` member such as `toString` by naming it as its
   * `code_challenge_method`.
   */
  getChallengeMethod(
    challengeMethod?: string | null,
  ): ChallengeMethod | undefined {
    return getChallengeMethod(this.challengeMethods, challengeMethod);
  }

  /** Validates that the challenge method is allowed. */
  validateChallengeMethod(challengeMethod?: string | null): boolean {
    return !!this.getChallengeMethod(challengeMethod);
  }

  /**
   * Verifies that a code verifier matches the authorization code's challenge.
   * https://datatracker.ietf.org/doc/html/rfc7636#section-4.6
   */
  async verifyCode(
    code: AuthorizationCode<App>,
    verifier: string,
  ): Promise<boolean> {
    if (!code.challenge) return false;
    const challengeMethod = this.getChallengeMethod(code.challengeMethod);
    if (challengeMethod) {
      const challenge = await challengeMethod(verifier);
      if (challenge !== code.challenge) return false;
    } else {
      throw new ServerError("code_challenge_method not implemented");
    }
    return true;
  }

  /**
   * Decides the scope the authorization endpoint grants, by the request's
   * `tokenPolicy`, so the authorization endpoint and the token request apply
   * one policy.
   *
   * @throws {InvalidScopeError} If the policy rejects the scope.
   */
  async acceptScope(
    client: App["client"],
    user: App["user"],
    scope: Scope | undefined,
    services: Pick<AuthorizationCodeGrantServices<App>, "tokenPolicy">,
  ): Promise<Scope | undefined> {
    return await acceptScope(client, user, scope, services.tokenPolicy);
  }

  /**
   * Generates and saves an authorization code with the request's
   * `authorizationCodeService`. For the confidential OpenID Connect exception,
   * also pass `clientService` to check the registration at issuance.
   *
   * @throws {InvalidRequestError} If a code without a challenge is ineligible.
   *
   * With an `actor`, `offline_access` is dropped from the code's scope: a
   * token with an actor never gets a refresh token.
   *
   * A code bound to a `resource`, `dpopJkt` or an `actor` is read back after saving;
   * when the store did not keep the exact value, the code is revoked and
   * never returned.
   *
   * @throws {ServerError} When `resource` is given to a grant without
   * `resourceIndicators`, `actor` is malformed (a level without a non-empty
   * string `sub` and `client_id`, or deeper than 8 levels), or the store does
   * not preserve a binding.
   */
  async generateAuthorizationCode(
    options: GenerateAuthorizationCodeOptions<App>,
    services: Pick<
      AuthorizationCodeGrantServices<App>,
      "authorizationCodeService"
    > & { clientService?: ClientService<App> },
  ): Promise<AuthorizationCode<App>> {
    const authenticationContext = snapshotAuthenticationContext(
      options.authenticationContext,
    );
    const { authorizationCodeService } = services;
    const {
      client,
      user,
      redirectUri,
      challenge,
      challengeMethod,
      nonce,
      resource,
      dpopJkt,
    } = options;
    if (resource != null && !this.resourcePolicy) {
      throw new ServerError("resource requires resourceIndicators");
    }
    const actor = options.actor == null ? undefined : copyActor(options.actor);
    if (actor === null) {
      throw new ServerError("authorization code actor is malformed");
    }
    const scope =
      actor && options.scope?.has("offline_access")
        ? options.scope.difference(new Scope("offline_access"))
        : options.scope;

    assertCodeChallenge(this, options);
    if (!challenge) {
      const { clientService } = services;
      if (
        challenge != null ||
        challengeMethod != null ||
        !nonce ||
        !scope?.has("openid") ||
        !clientService
      ) {
        throw new InvalidRequestError("code_challenge required");
      }
      const registered = await fixedAnswer(() => clientService.get(client.id));
      const probe = await fixedAnswer(() =>
        clientService.getAuthenticated(client.id),
      );
      if (registered?.value?.id !== client.id || !probe || probe.value) {
        throw new InvalidRequestError("code_challenge required");
      }
    }

    const authorizationCode: AuthorizationCode<App> = {
      code: Secret.from(
        await authorizationCodeService.generateCode(client, user, scope),
      ),
      expiresAt: await authorizationCodeService.expiresAt(client, user, scope),
      client,
      user,
    };

    if (scope) authorizationCode.scope = scope;
    if (redirectUri) authorizationCode.redirectUri = redirectUri;
    if (challenge) authorizationCode.challenge = challenge;
    if (challengeMethod) authorizationCode.challengeMethod = challengeMethod;
    if (nonce) authorizationCode.nonce = nonce;
    if (authenticationContext) {
      authorizationCode.authenticationContext = authenticationContext;
    }
    if (resource != null) authorizationCode.resource = resource;
    if (actor) authorizationCode.actor = actor;
    if (dpopJkt != null) authorizationCode.dpopJkt = dpopJkt;

    const saved = await authorizationCodeService.save(authorizationCode);
    const readBack =
      resource != null || actor || dpopJkt != null || (!challenge && nonce)
        ? await authorizationCodeService.get(authorizationCode.code.expose())
        : undefined;
    if (
      !challenge &&
      nonce &&
      (saved.nonce !== nonce || readBack?.nonce !== nonce)
    ) {
      await this.#revokeUnsaved(authorizationCodeService, authorizationCode);
      throw new ServerError(
        "authorization code storage did not preserve nonce",
      );
    }
    if (
      dpopJkt != null &&
      (saved.dpopJkt !== dpopJkt || readBack?.dpopJkt !== dpopJkt)
    ) {
      await this.#revokeUnsaved(authorizationCodeService, authorizationCode);
      throw new ServerError(
        "authorization code storage did not preserve dpop_jkt",
      );
    }
    if (
      actor &&
      (!sameActor(saved.actor, actor) || !sameActor(readBack?.actor, actor))
    ) {
      await this.#revokeUnsaved(authorizationCodeService, authorizationCode);
      throw new ServerError(
        "authorization code storage did not preserve actor",
      );
    }
    if (
      resource != null &&
      (saved.resource !== resource || readBack?.resource !== resource)
    ) {
      try {
        await authorizationCodeService.revoke(authorizationCode.code.expose());
      } catch (error) {
        console.error(
          "[@udibo/oauth2] could not revoke a code whose store dropped its resource:",
          error instanceof Error ? error.message : error,
        );
      }
      throw new ServerError(
        "authorization code storage did not preserve resource",
      );
    }
    return saved;
  }

  /**
   * Handles a token request for the authorization code grant.
   *
   * Exchanges an authorization code for an access token. If PKCE was used
   * during authorization, the code_verifier must be provided.
   *
   * A failed exchange still consumes the code: one that fails the
   * client-match, verifier or `redirect_uri` check, whose token cannot be
   * generated, or that `exchangeCode` refuses with an OAuth2 error, is claimed
   * before the error is thrown. Any other error from `exchangeCode`, such as a
   * lost database connection, leaves the code claimable. Only the caller whose
   * claim wins receives a token, given an atomic
   * `authorizationCodeService.revoke`.
   *
   * The grant claims the code and saves the token in one call to
   * {@linkcode AuthorizationCodeTokenStore.exchangeCode}, so a replay always
   * finds the token to revoke.
   *
   * A code presented after it was claimed, whether it was gone when the
   * request read it or a concurrent exchange won the claim, even one that
   * then fails its checks, asks
   * `tokenService.revokeCode` to revoke the tokens issued from it on behalf of
   * the presenting client, fires `onCodeReuse` when it did, and fails with
   * `invalid_grant` (RFC 6819 §4.4.1.1). The replay must prove it could have
   * redeemed the code: a client that authenticated with a `client_secret` in
   * `request` asks with the client alone, and any other client asks with the
   * SHA-256 hex digest of the `code_verifier` it presented, which `revokeCode`
   * matches against {@linkcode Token.codeVerifierHash}. Without a verifier,
   * such a client's replay revokes nothing. Pass the client that
   * {@linkcode authenticateClient} returned for this same request.
   * A code redeemed with PKCE issues its token with `codeVerifierHash` set.
   *
   * The tokens issued are bound to the code's
   * {@linkcode AuthorizationCode.resource}, when it has one. With
   * a {@linkcode resourcePolicy}, a `resource` on the token request
   * must equal it exactly, character for character; a different, malformed
   * or repeated value, or any value for a code issued without a resource, is
   * `invalid_target` and consumes the code like the checks above.
   *
   * @throws {InvalidRequestError} When `code` is missing, a required `code_verifier` is absent, or the verifier is malformed.
   * @throws {InvalidGrantError} When the code is unknown, expired, already claimed, was issued to another client, or its verifier or `redirect_uri` does not match; or when the token it saved was revoked before it could be returned.
   * @throws {InvalidTargetError} When an opted-in token request names a resource other than the code's.
   * @throws {ServerError} When the token store does not round-trip the code's resource.
   * @see https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.3
   * @see https://datatracker.ietf.org/doc/html/rfc7636#section-4.5
   */
  async token(
    { body, prepareResponse }: TokenRequest,
    services: AuthorizationCodeGrantServices<App>,
    { client, method }: AuthenticatedClient<App["client"]>,
    binding?: TokenRequestBinding,
  ): Promise<Token<App>> {
    const { authorizationCodeService, tokenService } = services;

    const code = body.get("code");
    if (typeof code !== "string") {
      throw new InvalidRequestError("code parameter required");
    }
    if (isSecretPlaceholder(code)) throw new InvalidGrantError("invalid code");

    const codeVerifier = body.get("code_verifier");
    const replay: CodeReplay<App["client"]> = {
      code,
      client: { client, method },
      codeVerifier: typeof codeVerifier === "string" ? codeVerifier : undefined,
    };
    const authorizationCode = await authorizationCodeService.get(code);
    if (!authorizationCode) {
      throw await this.#refuseClaimedCode(tokenService, replay, "invalid code");
    }
    if (isPast(authorizationCode.expiresAt, this.clock.now())) {
      throw new InvalidGrantError("invalid code");
    }

    const resource = authorizationCode.resource ?? undefined;
    let token: Token<App>;
    try {
      await this.#checkExchange(authorizationCode, { client, method }, body);
      if (
        authorizationCode.dpopJkt != null &&
        authorizationCode.dpopJkt !== binding?.confirmation?.jkt
      ) {
        throw new InvalidGrantError("invalid code");
      }
      token = await generateToken(this, services, {
        client,
        user: authorizationCode.user,
        scope: authorizationCode.scope ?? undefined,
        authenticationContext: authorizationCode.authenticationContext,
        resource,
        extensions: codeExtensions(binding, authorizationCode.actor),
      });
    } catch (error) {
      await this.#consumeFailedExchange(
        authorizationCodeService,
        tokenService,
        replay,
      );
      throw error;
    }
    token.code = new Secret(code);
    if (replay.codeVerifier !== undefined) {
      token.codeVerifierHash = await sha256Hash(replay.codeVerifier);
    }

    await prepareResponse?.(
      authorizationCode.nonce
        ? { ...token, nonce: authorizationCode.nonce }
        : token,
    );
    const exchange = await settleCodeExchange(() =>
      tokenService.exchangeCode(code, authorizationCode, token),
    );
    if (exchange.kind === "claimed") {
      throw await this.#refuseClaimedCode(tokenService, replay);
    }
    if (exchange.kind === "refused") {
      await this.#consumeFailedExchange(
        authorizationCodeService,
        tokenService,
        replay,
      );
      throw exchange.error;
    }
    const saved = exchange.token;
    if (resource !== undefined || this.resourcePolicy) {
      await assertStoredResource(tokenService, saved, resource);
    }
    if (authorizationCode.actor) {
      await assertStoredActor(tokenService, saved, authorizationCode.actor);
    }
    if (authorizationCode.nonce) saved.nonce = authorizationCode.nonce;
    return saved;
  }

  async #revokeUnsaved(
    authorizationCodeService: AuthorizationCodeService<App>,
    authorizationCode: AuthorizationCode<App>,
  ): Promise<void> {
    try {
      await authorizationCodeService.revoke(authorizationCode.code.expose());
    } catch (error) {
      console.error(
        "[@udibo/oauth2] could not revoke a code whose store dropped a binding:",
        error instanceof Error ? error.message : error,
      );
    }
  }

  async #checkExchange(
    authorizationCode: AuthorizationCode<App>,
    { client, method }: AuthenticatedClient<App["client"]>,
    body: FormData,
  ): Promise<void> {
    const codeVerifier = body.get("code_verifier");
    if (typeof codeVerifier === "string") {
      if (!validateCodeVerifier(codeVerifier)) {
        throw new InvalidRequestError(
          "code_verifier must be 43-128 characters using [A-Z] / [a-z] / [0-9] / - / . / _ / ~",
        );
      }
      if (!(await this.verifyCode(authorizationCode, codeVerifier))) {
        throw new InvalidGrantError("code_verifier verification failed");
      }
    } else if (authorizationCode.challenge) {
      throw new InvalidRequestError("code_verifier required");
    } else if (this.requirePKCE) {
      throw new InvalidRequestError("PKCE is required for this grant");
    } else if (
      method === "none" ||
      !authorizationCode.nonce ||
      !authorizationCode.scope?.has("openid")
    ) {
      throw new InvalidGrantError("invalid code");
    }

    if (client.id !== authorizationCode.client.id) {
      throw new InvalidGrantError("code was issued to another client");
    }

    const redirectUri = body.get("redirect_uri");
    const expectedRedirectUri = authorizationCode.redirectUri;
    if (expectedRedirectUri) {
      if (typeof redirectUri !== "string") {
        throw new InvalidGrantError("redirect_uri parameter required");
      } else if (redirectUri !== expectedRedirectUri) {
        throw new InvalidGrantError("incorrect redirect_uri");
      }
    } else if (redirectUri) {
      throw new InvalidGrantError("did not expect redirect_uri parameter");
    }

    if (this.resourcePolicy) {
      const requested = resourceIndicatorOf(body);
      if (
        requested !== undefined &&
        requested !== (authorizationCode.resource ?? undefined)
      ) {
        throw new InvalidTargetError("invalid resource");
      }
    }
  }

  async #consumeFailedExchange(
    authorizationCodeService: AuthorizationCodeGrantServices<App>["authorizationCodeService"],
    tokenService: AuthorizationCodeGrantServices<App>["tokenService"],
    replay: CodeReplay<App["client"]>,
  ): Promise<void> {
    try {
      if (!(await authorizationCodeService.revoke(replay.code))) {
        await this.#refuseClaimedCode(tokenService, replay);
      }
    } catch (error) {
      console.error(
        "[@udibo/oauth2] could not consume the code of a failed exchange:",
        error instanceof Error ? error.message : error,
      );
    }
  }

  async #refuseClaimedCode(
    tokenService: AuthorizationCodeGrantServices<App>["tokenService"],
    {
      code,
      client: { client, method },
      codeVerifier,
    }: CodeReplay<App["client"]>,
    unrevokedMessage = "code already used",
  ): Promise<OAuth2Error> {
    let revoked = false;
    if (method !== "none") {
      revoked = await tokenService.revokeCode(code, client);
    } else if (codeVerifier !== undefined) {
      revoked = await tokenService.revokeCode(
        code,
        client,
        await sha256Hash(codeVerifier),
      );
    }
    if (!revoked) return new InvalidGrantError(unrevokedMessage);
    await this.#notifyCodeReuse({ codeHash: await sha256Hash(code), client });
    return new InvalidGrantError("code already used");
  }

  async #notifyCodeReuse(event: CodeReuseEvent<App["client"]>): Promise<void> {
    if (!this.#onCodeReuse) return;
    try {
      await this.#onCodeReuse(event);
    } catch (error) {
      console.error(
        "[@udibo/oauth2] onCodeReuse hook failed:",
        error instanceof Error ? error.message : error,
      );
    }
  }
}
/**
 * The constructor of {@linkcode AuthorizationCodeGrant}. Called without type arguments it
 * infers the client and user types from the services passed; called with
 * them it takes the one `{ client; user }` object type.
 */
export interface AuthorizationCodeGrantConstructor {
  /**
   * Builds a {@linkcode AuthorizationCodeGrant} whose client and user types come from the
   * authorization server slot it is put in.
   */
  new (
    options?: AuthorizationCodeGrantOptions<AnyOAuth2Types>,
  ): AuthorizationCodeGrant<AnyOAuth2Types>;
  /**
   * Builds a {@linkcode AuthorizationCodeGrant} for the application's types written out as
   * one `{ client; user }` object type.
   */
  new <
    // oxlint-disable-next-line typescript/no-explicit-any
    App extends OAuth2Types = any,
  >(
    options?: AuthorizationCodeGrantOptions<App>,
  ): AuthorizationCodeGrant<App>;
  /** The prototype every {@linkcode AuthorizationCodeGrant} shares. */
  // oxlint-disable-next-line typescript/no-explicit-any
  readonly prototype: AuthorizationCodeGrant<any>;
}

/**
 * The authorization code grant type.
 *
 * Implements RFC 6749 Section 4.1 with PKCE support (RFC 7636).
 *
 * PKCE (Proof Key for Code Exchange) is **required by default** for all
 * clients, including confidential ones, per OAuth 2.1. Set `requirePKCE: false`
 * only for confidential OpenID Connect clients that check a nonce at redemption.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-4.1
 * @see https://datatracker.ietf.org/doc/html/rfc7636
 * @see https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics#section-2.1.1
 */
export const AuthorizationCodeGrant: AuthorizationCodeGrantConstructor =
  AuthorizationCodeGrantClass;
/** A {@linkcode AuthorizationCodeGrant} instance, typed for the application's `{ client; user }` types. */
export type AuthorizationCodeGrant<
  // oxlint-disable-next-line typescript/no-explicit-any
  App extends OAuth2Types = any,
> = AuthorizationCodeGrantClass<App>;

function codeExtensions(
  binding: TokenRequestBinding | undefined,
  actor: ActorClaim | undefined,
): AccessTokenExtensions | undefined {
  const extensions = bindingExtensions(binding);
  if (!actor) return extensions;
  return { ...extensions, actor };
}

async function assertStoredActor<App extends OAuth2Types>(
  tokenService: AuthorizationCodeGrantServices<App>["tokenService"],
  saved: Token<App>,
  actor: ActorClaim,
): Promise<void> {
  if (sameActor(saved.actor, actor)) {
    const readBack = await tokenService.getToken(saved.accessToken.expose());
    if (!readBack) throw new InvalidGrantError("grant was revoked");
    if (sameActor(readBack.actor, actor)) return;
  }
  try {
    await tokenService.revoke(saved.accessToken.expose(), "access_token");
  } catch (error) {
    console.error(
      "[@udibo/oauth2] could not revoke a token whose store dropped its actor:",
      error instanceof Error ? error.message : error,
    );
  }
  throw new ServerError("token storage did not preserve actor");
}
