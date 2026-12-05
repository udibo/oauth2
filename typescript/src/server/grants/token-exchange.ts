/**
 * Token exchange grant type implementation.
 * RFC 8693.
 * @module
 */

import {
  InvalidClientError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  InvalidTargetError,
  ServerError,
} from "../../errors.ts";
import type { ClientInterface } from "../../models/client.ts";
import type {
  AbstractScope,
  BasicScope,
  ScopeConstructor,
} from "../../models/scope.ts";
import type { ActorClaim, Token } from "../../models/token.ts";
import { resourceIndicatorOf } from "../_resource-indicator.ts";
import {
  authenticateClientCredentials,
  extractClientCredentials,
} from "../client-authentication.ts";
import { type SigningKeyProvider, verifyJwt } from "../signing-keys.ts";
import { sha256Hash } from "../utils/hash.ts";
import type { Clock } from "../../utils/clock.ts";
import type { ResourcePolicy } from "../services/token.ts";
import {
  acceptScope,
  bindingExtensions,
  generateToken,
  type Grant,
  type GrantOptions,
  type GrantServices,
  grantSettings,
  parseScope,
  saveIssuedToken,
  type TokenRequestBinding,
} from "./grant.ts";

/** The RFC 8693 `grant_type` value. */
export const TOKEN_EXCHANGE_GRANT_TYPE =
  "urn:ietf:params:oauth:grant-type:token-exchange" as const;

/** The RFC 8693 token type identifier for an OAuth 2.0 access token. */
export const ACCESS_TOKEN_TYPE =
  "urn:ietf:params:oauth:token-type:access_token" as const;

/**
 * Parameters a token exchange request may carry at most once. `resource` and
 * `audience` are left to the grant, which refuses repeats with
 * `invalid_target`.
 */
export const TOKEN_EXCHANGE_PARAMETERS: readonly string[] = [
  "subject_token",
  "subject_token_type",
  "actor_token",
  "actor_token_type",
  "requested_token_type",
  "scope",
];

const DEFAULT_MAX_ACTOR_DEPTH = 4;
const MAX_ACTOR_DEPTH_LIMIT = 8;

/** Services required by the token exchange grant. */
export type TokenExchangeGrantServices<
  Client extends ClientInterface,
  User,
  S extends AbstractScope,
> = GrantServices<Client, User, S>;

/**
 * What a token exchange policy hook decides on. `actor` is the `act` claim
 * the issued token will carry when the exchange is a delegation.
 */
export interface TokenExchangeContext<
  Client extends ClientInterface,
  User,
  S extends AbstractScope,
> {
  /** The authenticated client asking for the exchange. */
  readonly client: Client;
  /** The subject token, as the token service resolved it. */
  readonly subject: Token<Client, User, S>;
  /** The actor token, when the request presented one. */
  readonly actorToken?: Token<Client, User, S>;
  /** The `act` claim a delegated token would carry. */
  readonly actor: ActorClaim;
  /** The scope the issued token would carry. */
  readonly scope?: S | null;
  /** The resource the issued token would be bound to. */
  readonly resource?: string;
}

/**
 * One token exchange outcome, for audit. It carries no token values, so it
 * can be logged as it is. `user`, `subjectClientId`, `actor`, `scope` and
 * `resource` are present once the grant has resolved them; a refusal early
 * in the request carries only what was known by then.
 */
export interface TokenExchangeEvent<
  Client extends ClientInterface,
  User,
  S extends AbstractScope,
> {
  /** Whether a token was issued. */
  readonly outcome: "issued" | "refused";
  /** The authenticated client that asked. */
  readonly client: Client;
  /** The subject token's user, when it resolved. */
  readonly user?: User;
  /** The client the subject token was issued to, when it resolved. */
  readonly subjectClientId?: string;
  /** The `act` claim of the issued token, or the one that was refused. */
  readonly actor?: ActorClaim;
  /** The scope issued or being checked. */
  readonly scope?: S | null;
  /** The resource issued or being checked. */
  readonly resource?: string;
  /**
   * The lowercase hex SHA-256 digest of the subject token, the value the
   * issued token stores as `exchangedFrom`. Present once the subject token
   * resolved.
   */
  readonly exchangedFrom?: string;
  /** When the issued token expires. */
  readonly expiresAt?: Date;
  /** Why the exchange was refused. */
  readonly error?: unknown;
}

/**
 * Options for the token exchange grant. It never issues a refresh token, so
 * `allowRefreshToken` is not offered.
 */
export interface TokenExchangeGrantOptions<
  Client extends ClientInterface,
  User,
  S extends AbstractScope,
> extends Omit<
  GrantOptions<Client, User, S, TokenExchangeGrantServices<Client, User, S>>,
  "allowRefreshToken"
> {
  /**
   * Opts issuance into single-resource indicators (RFC 8707), each decided by
   * this policy. Omit it to refuse `resource` and `audience` on the request
   * and inherit the subject token's binding.
   */
  resourceIndicators?: ResourcePolicy<Client, User, S>;
  /**
   * The most `act` levels an issued token may carry, from 1 to 8. Defaults
   * to 4. An exchange that would exceed it is refused with `invalid_grant`.
   */
  maxActorDepth?: number;
  /** Maps a user to the `sub` an `act` claim names. Defaults to its `id`. */
  subjectOf?: (user: User) => string;
  /**
   * The authorization server's issuer, compared with a `may_act.iss`. A
   * subject token whose `may_act` names an issuer is refused without it.
   */
  issuer?: string;
  /**
   * Additional delegation policy. Only `true` lets the exchange proceed;
   * anything else is `invalid_grant`. A subject token's `may_act` is checked
   * first and cannot be overridden here.
   */
  mayAct?: (
    context: TokenExchangeContext<Client, User, S>,
  ) => boolean | Promise<boolean>;
  /**
   * Allows impersonation: when it resolves `true`, the issued token carries
   * no new `act` and speaks only as the subject. Leave it unset to issue only
   * delegated tokens, which name their actor.
   */
  impersonation?: (
    context: TokenExchangeContext<Client, User, S>,
  ) => boolean | Promise<boolean>;
  /**
   * Admits a client that presents no client secret. Without it, only
   * confidential clients may exchange tokens.
   */
  allowPublicClient?: (client: Client) => boolean | Promise<boolean>;
  /**
   * Keys this server signs access tokens with. A signed subject token whose
   * claims the token service does not return is verified with them so its
   * `may_act` is enforced. Without them, such a subject token is refused.
   */
  signingKeys?: SigningKeyProvider;
  /**
   * Called once for every exchange, issued or refused, after the outcome is
   * known. A rejection is logged and never changes the outcome.
   */
  onExchange?: (
    event: TokenExchangeEvent<Client, User, S>,
  ) => void | Promise<void>;
}

type Mutable<T> = { -readonly [K in keyof T]: T[K] };

function actorDepth(actor: ActorClaim | undefined): number {
  let depth = 0;
  for (let level = actor; level; level = level.act) depth++;
  return depth;
}

function sameActor(
  left: ActorClaim | undefined,
  right: ActorClaim | undefined,
): boolean {
  return JSON.stringify(left) === JSON.stringify(right);
}

function singleString(body: FormData, name: string): string | undefined {
  const value = body.get(name);
  if (value === null) return undefined;
  if (typeof value !== "string" || value === "") {
    throw new InvalidRequestError(`invalid ${name}`);
  }
  return value;
}

function isActive<
  Client extends ClientInterface,
  User,
  S extends AbstractScope,
>(
  token: Token<Client, User, S> | undefined,
  now: number,
): token is Token<Client, User, S> {
  return (
    token !== undefined &&
    (!token.accessTokenExpiresAt || token.accessTokenExpiresAt.getTime() > now)
  );
}

function earliest(...dates: (Date | undefined)[]): Date | undefined {
  let result: Date | undefined;
  for (const date of dates) {
    if (date && (!result || date < result)) result = date;
  }
  return result;
}

/**
 * The OAuth 2.0 token exchange grant (RFC 8693).
 * https://datatracker.ietf.org/doc/html/rfc8693
 *
 * An authenticated client trades an access token this server issued (the
 * subject token) for a new access token that can never carry more scope, a
 * later expiry or a different resource than the policy allows. Only
 * `urn:ietf:params:oauth:token-type:access_token` is accepted as a subject
 * or actor token type and as the requested type; other types are refused
 * with `invalid_request`. No refresh token is issued.
 *
 * **Delegation is the default.** The issued token names its actor in `act`:
 * the subject of an `actor_token` that was issued to the authenticated
 * client, or the authenticated client itself when no actor token is sent.
 * An actor token that was itself issued by token exchange is refused, so a
 * client cannot name as its actor a user whose token it merely received. A
 * subject token must have a user; a machine token is refused.
 * An existing `act` chain is nested, never flattened, and bounded by
 * `maxActorDepth`. A token without a new `act` is issued only when the
 * `impersonation` hook allows it.
 *
 * **Attenuation.** A requested scope must be held by the subject token (and
 * the actor token, when one is presented); without one, the subject's scope is
 * used. `acceptedScope` may narrow it but never widen it. The expiry is no
 * later than the subject's and the actor's. `resource` and `audience` name one
 * absolute URI, checked by the `resourceIndicators` policy with
 * `{ grantType: TOKEN_EXCHANGE_GRANT_TYPE }` when the grant has one; without
 * it, the subject's resource binding is inherited.
 *
 * **Storage.** The token service must persist `Token.actor` and
 * `Token.exchangedFrom`, and treat a token as revoked once the token it was
 * exchanged from is revoked. The grant reads the saved token back and
 * refuses it when either was lost; `runTokenExchangeContractTests` checks a
 * token service. A subject token's `may_act` is read from the claims the
 * token service returns, or by verifying a signed subject token with
 * `signingKeys`; a signed subject token is refused when neither is available.
 * `onExchange` receives every outcome for audit.
 *
 * @example
 * ```ts
 * import { BasicScope, type ClientInterface } from "@udibo/oauth2/server";
 * import {
 *   type TokenExchangeGrantServices,
 *   TokenExchangeGrant,
 * } from "@udibo/oauth2/server/authorization";
 *
 * declare const services: TokenExchangeGrantServices<
 *   ClientInterface,
 *   { id: string },
 *   BasicScope
 * >;
 *
 * const tokenExchange = new TokenExchangeGrant({
 *   resolve: () => services,
 *   maxActorDepth: 3,
 * });
 * ```
 */
export class TokenExchangeGrant<
  Client extends ClientInterface,
  User,
  S extends AbstractScope = BasicScope,
> implements Grant<Client, User, S> {
  /** Constructor used to parse scope strings into scope objects. */
  readonly Scope: ScopeConstructor<S>;
  /** Whether tokens with a user are issued a refresh token. */
  readonly allowRefreshToken: boolean;
  /** Time source for expiry checks. */
  readonly clock: Clock;
  readonly #resolve: (
    request: Request,
  ) =>
    | TokenExchangeGrantServices<Client, User, S>
    | Promise<TokenExchangeGrantServices<Client, User, S>>;
  /** The OAuth2 grant type: `urn:ietf:params:oauth:grant-type:token-exchange`. */
  readonly grantType: typeof TOKEN_EXCHANGE_GRANT_TYPE =
    TOKEN_EXCHANGE_GRANT_TYPE;
  /** An exchange records no new authentication event, so no id_token. */
  readonly issuesIdToken = false;
  /** Every response states that an access token was issued. */
  readonly issuedTokenType: typeof ACCESS_TOKEN_TYPE = ACCESS_TOKEN_TYPE;
  /** The most `act` levels an issued token may carry. */
  readonly maxActorDepth: number;
  /**
   * The policy deciding the RFC 8707 resource bound to each token, or
   * `undefined` when resource indicators are off.
   */
  readonly resourcePolicy: ResourcePolicy<Client, User, S> | undefined;
  readonly #options: TokenExchangeGrantOptions<Client, User, S>;

  /**
   * Creates the grant from its {@linkcode TokenExchangeGrantOptions}.
   * @throws {RangeError} If `maxActorDepth` is not an integer from 1 to 8.
   */
  constructor(options: TokenExchangeGrantOptions<Client, User, S>) {
    const settings = grantSettings({ ...options, allowRefreshToken: false });
    this.Scope = settings.Scope;
    this.allowRefreshToken = settings.allowRefreshToken;
    this.clock = settings.clock;
    this.#resolve = options.resolve;
    this.resourcePolicy = options.resourceIndicators;
    const depth = options.maxActorDepth ?? DEFAULT_MAX_ACTOR_DEPTH;
    if (
      !Number.isInteger(depth) ||
      depth < 1 ||
      depth > MAX_ACTOR_DEPTH_LIMIT
    ) {
      throw new RangeError(
        `maxActorDepth must be an integer from 1 to ${MAX_ACTOR_DEPTH_LIMIT}`,
      );
    }
    this.maxActorDepth = depth;
    this.#options = options;
  }

  /** The services this grant needs for `request`, from its `resolve` option. */
  protected resolveServices(
    request: Request,
  ): Promise<TokenExchangeGrantServices<Client, User, S>> {
    return Promise.resolve(this.#resolve(request));
  }

  /**
   * Authenticates the client. A request without a client secret is refused
   * unless `allowPublicClient` admits the client.
   * @throws {InvalidClientError} If authentication fails or a public client
   * is not admitted.
   */
  async getAuthenticatedClient(
    request: Request,
    body: FormData,
  ): Promise<Client> {
    const credentials = extractClientCredentials(request, body);
    const { clientService } = await this.resolveServices(request);
    const client = await authenticateClientCredentials(
      credentials,
      clientService,
    );
    if (
      !credentials.clientSecret &&
      (await this.#options.allowPublicClient?.(client)) !== true
    ) {
      throw new InvalidClientError("client authentication failed");
    }
    return client;
  }

  /**
   * Exchanges a subject token for a new access token.
   *
   * @throws {InvalidRequestError} For a missing or unsupported parameter or
   * token type.
   * @throws {InvalidGrantError} When the subject or actor token is not active,
   * the actor token was issued to another client, `may_act` or `mayAct`
   * refuses the actor, or the `act` chain would be too deep.
   * @throws {InvalidScopeError} When the scope exceeds the subject's or
   * actor's.
   * @throws {InvalidTargetError} For a malformed, conflicting or refused
   * target.
   * @throws {ServerError} When storage drops the actor or exchange link.
   */
  async token(
    request: Request,
    client: Client,
    body: FormData,
    binding?: TokenRequestBinding,
  ): Promise<Token<Client, User, S>> {
    const record: Partial<Mutable<TokenExchangeEvent<Client, User, S>>> = {};
    try {
      const token = await this.#exchange(
        request,
        client,
        body,
        record,
        binding,
      );
      await this.#emit({
        ...record,
        outcome: "issued",
        client,
        ...(token.accessTokenExpiresAt
          ? { expiresAt: token.accessTokenExpiresAt }
          : {}),
      });
      return token;
    } catch (error) {
      await this.#emit({ ...record, outcome: "refused", client, error });
      throw error;
    }
  }

  async #emit(event: TokenExchangeEvent<Client, User, S>): Promise<void> {
    if (!this.#options.onExchange) return;
    try {
      await this.#options.onExchange(event);
    } catch (error) {
      console.error(
        "[@udibo/oauth2] token exchange audit hook failed:",
        error instanceof Error ? error.message : error,
      );
    }
  }

  async #exchange(
    request: Request,
    client: Client,
    body: FormData,
    record: Partial<Mutable<TokenExchangeEvent<Client, User, S>>>,
    binding: TokenRequestBinding | undefined,
  ): Promise<Token<Client, User, S>> {
    const services = await this.resolveServices(request);
    const { tokenService } = services;

    const subjectToken = singleString(body, "subject_token");
    const subjectTokenType = singleString(body, "subject_token_type");
    if (!subjectToken || !subjectTokenType) {
      throw new InvalidRequestError(
        "subject_token and subject_token_type are required",
      );
    }
    if (subjectTokenType !== ACCESS_TOKEN_TYPE) {
      throw new InvalidRequestError("unsupported subject_token_type");
    }
    const actorTokenValue = singleString(body, "actor_token");
    const actorTokenType = singleString(body, "actor_token_type");
    if ((actorTokenValue === undefined) !== (actorTokenType === undefined)) {
      throw new InvalidRequestError(
        "actor_token and actor_token_type must be sent together",
      );
    }
    if (actorTokenType !== undefined && actorTokenType !== ACCESS_TOKEN_TYPE) {
      throw new InvalidRequestError("unsupported actor_token_type");
    }
    const requestedType = singleString(body, "requested_token_type");
    if (requestedType !== undefined && requestedType !== ACCESS_TOKEN_TYPE) {
      throw new InvalidRequestError("unsupported requested_token_type");
    }
    const requestedResource = this.#requestedTarget(body);

    const subject = await tokenService.getToken(subjectToken);
    if (!isActive(subject, this.clock.now())) {
      throw new InvalidGrantError("subject_token is not active");
    }
    record.subjectClientId = subject.client.id;
    record.exchangedFrom = await sha256Hash(subjectToken);
    if (subject.user !== undefined) record.user = subject.user;
    if (subject.user === undefined) {
      throw new InvalidGrantError("subject_token has no user");
    }
    assertProofHolder(subject, binding, "subject_token");

    let actorToken: Token<Client, User, S> | undefined;
    let actor: ActorClaim;
    if (actorTokenValue !== undefined) {
      const resolved = await tokenService.getToken(actorTokenValue);
      if (!isActive(resolved, this.clock.now())) {
        throw new InvalidGrantError("actor_token is not active");
      }
      if (resolved.client.id !== client.id) {
        throw new InvalidGrantError(
          "actor_token was not issued to this client",
        );
      }
      if (
        resolved.actor !== undefined ||
        resolved.exchangedFrom !== undefined
      ) {
        throw new InvalidGrantError("actor_token was issued by token exchange");
      }
      assertProofHolder(resolved, binding, "actor_token");
      actorToken = resolved;
      actor = { sub: this.#subjectOf(resolved), client_id: client.id };
    } else {
      actor = { sub: client.id, client_id: client.id };
    }
    if (subject.actor) actor.act = subject.actor;
    record.actor = actor;
    if (actorDepth(actor) > this.maxActorDepth) {
      throw new InvalidGrantError("delegation chain too deep");
    }

    const scope = await this.#attenuatedScope(
      body,
      client,
      subject,
      actorToken,
      services.tokenPolicy,
    );
    record.scope = scope;

    let resource = requestedResource ?? subject.resource;
    const resourcePolicy = this.resourcePolicy;
    if (resourcePolicy !== undefined) {
      if (
        (await resourcePolicy.acceptedResource(
          client,
          subject.user,
          resource,
          scope,
          { grantType: this.grantType },
        )) !== true
      ) {
        throw new InvalidTargetError("invalid resource");
      }
    } else if (requestedResource !== undefined) {
      throw new InvalidTargetError("invalid resource");
    } else {
      resource = subject.resource;
    }

    if (resource !== undefined) record.resource = resource;
    const context: TokenExchangeContext<Client, User, S> = {
      client,
      subject,
      actor,
      scope,
      ...(actorToken ? { actorToken } : {}),
      ...(resource !== undefined ? { resource } : {}),
    };
    await this.#assertMayAct(subjectToken, subject, actor);
    if (
      this.#options.mayAct &&
      (await this.#options.mayAct(context)) !== true
    ) {
      throw new InvalidGrantError("actor may not act for the subject");
    }
    const impersonate = (await this.#options.impersonation?.(context)) === true;
    const issuedActor = impersonate ? subject.actor : actor;
    record.actor = issuedActor;

    const token = await generateToken(this, services, {
      client,
      user: subject.user,
      scope,
      authenticationContext: subject.authenticationContext,
      familyExpiresAt: earliest(
        subject.accessTokenExpiresAt,
        actorToken?.accessTokenExpiresAt,
      ),
      resource,
      extensions:
        issuedActor || binding?.confirmation
          ? {
              ...(issuedActor ? { actor: issuedActor } : {}),
              ...bindingExtensions(binding),
            }
          : undefined,
    });
    token.exchangedFrom = record.exchangedFrom;
    const saved = await saveIssuedToken(tokenService, token);
    await this.#assertStored(tokenService, saved, token, resource);
    return saved;
  }

  #subjectOf(token: Token<Client, User, S>): string {
    if (token.user === undefined) return token.client.id;
    if (this.#options.subjectOf) return this.#options.subjectOf(token.user);
    const id = (token.user as { id?: unknown }).id;
    if (typeof id !== "string" || id === "") {
      throw new ServerError("cannot name the actor token's subject");
    }
    return id;
  }

  #requestedTarget(body: FormData): string | undefined {
    const resource = resourceIndicatorOf(body);
    const audiences = body.getAll("audience");
    if (audiences.length === 0) return resource;
    const audience = resourceIndicatorOf(
      new URLSearchParams(
        audiences.map((value) => [
          "resource",
          typeof value === "string" ? value : "",
        ]),
      ),
    );
    if (resource !== undefined && resource !== audience) {
      throw new InvalidTargetError("resource and audience disagree");
    }
    return audience;
  }

  async #attenuatedScope(
    body: FormData,
    client: Client,
    subject: Token<Client, User, S>,
    actorToken: Token<Client, User, S> | undefined,
    tokenPolicy: TokenExchangeGrantServices<Client, User, S>["tokenPolicy"],
  ): Promise<S | undefined> {
    const scopeText = body.get("scope");
    const requested =
      parseScope(
        this.Scope,
        typeof scopeText === "string" ? scopeText : undefined,
      ) ??
      (subject.scope
        ? parseScope(this.Scope, subject.scope.toString())
        : undefined);
    const within = (scope: S | undefined): boolean =>
      !scope ||
      scope.size === 0 ||
      (!!subject.scope &&
        subject.scope.has(scope) &&
        (!actorToken || (!!actorToken.scope && actorToken.scope.has(scope))));
    if (!within(requested)) throw new InvalidScopeError("invalid scope");
    const accepted = await acceptScope(
      client,
      subject.user,
      requested,
      tokenPolicy,
    );
    if (!within(accepted)) throw new InvalidScopeError("invalid scope");
    return accepted;
  }

  async #subjectClaims(
    subjectToken: string,
    subject: Token<Client, User, S>,
  ): Promise<Record<string, unknown> | undefined> {
    if (subject.claims) return subject.claims;
    if (subjectToken.split(".").length !== 3) return undefined;
    const signingKeys = this.#options.signingKeys;
    if (!signingKeys) {
      throw new ServerError(
        "a signed subject_token needs signingKeys to check may_act",
      );
    }
    const { keys } = await signingKeys.getPublicJwks();
    for (const key of keys) {
      const claims = await verifyJwt(subjectToken, key, { clock: this.clock });
      if (claims) return claims;
    }
    throw new InvalidGrantError("subject_token is not active");
  }

  async #assertMayAct(
    subjectToken: string,
    subject: Token<Client, User, S>,
    actor: ActorClaim,
  ): Promise<void> {
    const claims = await this.#subjectClaims(subjectToken, subject);
    const mayAct = claims?.may_act;
    if (mayAct === undefined) return;
    if (typeof mayAct !== "object" || mayAct === null) {
      throw new InvalidGrantError("actor may not act for the subject");
    }
    for (const [name, value] of Object.entries(mayAct)) {
      const matches =
        name === "sub"
          ? value === actor.sub
          : name === "client_id"
            ? value === actor.client_id
            : name === "iss"
              ? this.#options.issuer !== undefined &&
                value === this.#options.issuer
              : false;
      if (!matches) {
        throw new InvalidGrantError("actor may not act for the subject");
      }
    }
  }

  async #assertStored(
    tokenService: TokenExchangeGrantServices<Client, User, S>["tokenService"],
    saved: Token<Client, User, S>,
    issued: Token<Client, User, S>,
    resource: string | undefined,
  ): Promise<void> {
    const kept = (token: Token<Client, User, S>): boolean =>
      sameActor(token.actor, issued.actor) &&
      token.exchangedFrom === issued.exchangedFrom &&
      token.confirmation?.jkt === issued.confirmation?.jkt &&
      token.resource === resource;
    if (!kept(saved)) {
      await this.#revokeRefused(tokenService, saved);
      throw new ServerError("token storage did not preserve the exchange");
    }
    const readBack = await tokenService.getToken(saved.accessToken);
    if (!readBack) throw new InvalidGrantError("grant was revoked");
    if (!kept(readBack)) {
      await this.#revokeRefused(tokenService, saved);
      throw new ServerError("token storage did not preserve the exchange");
    }
  }

  async #revokeRefused(
    tokenService: TokenExchangeGrantServices<Client, User, S>["tokenService"],
    token: Token<Client, User, S>,
  ): Promise<void> {
    try {
      await tokenService.revoke(token.accessToken, "access_token");
    } catch (error) {
      console.error(
        "[@udibo/oauth2] could not revoke a token refused at its exchange read-back:",
        error instanceof Error ? error.message : error,
      );
    }
  }
}

function assertProofHolder(
  token: Token<ClientInterface, unknown, AbstractScope>,
  binding: TokenRequestBinding | undefined,
  parameter: string,
): void {
  if (
    token.confirmation &&
    binding?.confirmation?.jkt !== token.confirmation.jkt
  ) {
    throw new InvalidGrantError(`${parameter} is bound to another DPoP key`);
  }
}
