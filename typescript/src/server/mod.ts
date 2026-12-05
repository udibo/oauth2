/**
 * Shared types for OAuth2 servers (both resource and authorization servers).
 *
 * This module exports errors, models, service interfaces, and utilities
 * common to both server types. Import server-specific classes from:
 * - `@udibo/oauth2/server/resource` for ResourceServer
 * - `@udibo/oauth2/server/authorization` for AuthorizationServer
 *
 * @module
 */

export type {
  AccessTokenFormat,
  ClientCredentials,
  ClientInterface,
} from "../models/client.ts";
export type { AuthorizeAuthenticationRequest } from "./authorization-server.ts";
export type {
  AuthenticationContext,
  AuthenticationRequest,
} from "../models/authentication.ts";
export type {
  ActorClaim,
  IntrospectionResponse,
  RefreshToken,
  Token,
  TokenConfirmation,
  TokenResponse,
} from "../models/token.ts";
export type { UserInterface } from "../models/user.ts";
export { type ScopeInterface, BasicScope } from "../models/scope.ts";
export type { ScopeConstructor } from "../models/scope.ts";
export {
  Authorization,
  authorizationFromClaims,
} from "../models/authorization.ts";
export type {
  AuthorizationFailure,
  AuthorizationInit,
  OrganizationContext,
  OrganizationMatch,
  OrganizationRequirement,
  RequireConditions,
} from "../models/authorization.ts";

export {
  AccessDeniedError,
  AccountSelectionRequiredError,
  AuthorizationPendingError,
  ConsentRequiredError,
  ExpiredTokenError,
  InsufficientPermissionsError,
  InsufficientScopeError,
  InteractionRequiredError,
  InvalidClientError,
  InvalidDpopProofError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  InvalidTokenError,
  InvalidTargetError,
  isOAuth2Error,
  LoginRequiredError,
  OAuth2Error,
  RequestNotSupportedError,
  RequestUriNotSupportedError,
  ServerError,
  SlowDownError,
  TemporarilyUnavailableError,
  toOAuth2Error,
  UnauthorizedClientError,
  UnsupportedGrantTypeError,
  UnsupportedResponseTypeError,
  UnsupportedTokenTypeError,
  UseDpopNonceError,
} from "../errors.ts";
export type {
  OAuth2ErrorClass,
  OAuth2ErrorOptions,
  OAuth2ProblemDetailsExtensions,
} from "../errors.ts";

export {
  type AuthenticationOutcome,
  satisfiesAuthenticationRequest,
} from "./authentication-request.ts";
export type { TokenReaderInterface } from "./services/token.ts";
export {
  DPOP_SIGNING_ALGORITHMS,
  MemoryDpopReplayStore,
  verifyDpopProof,
} from "./dpop.ts";
export type {
  DpopNonceOptions,
  DpopOptions,
  DpopProof,
  DpopProofTarget,
  DpopReplayStore,
} from "./dpop.ts";

export {
  checkRedirectUriPattern,
  isRedirectUriPattern,
  matchRedirectUri,
} from "./redirect-uri.ts";
export type {
  IsPublicSuffix,
  RedirectUriPatternRule,
  RedirectUriPatternViolation,
} from "./redirect-uri.ts";
