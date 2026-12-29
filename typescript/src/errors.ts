/**
 * OAuth2 error classes following RFC 6749.
 *
 * These error classes map to the OAuth2 error codes defined in:
 * - RFC 6749 Section 4.1.2.1 (Authorization errors)
 * - RFC 6749 Section 5.2 (Token errors)
 * - RFC 6750 Section 3.1 (Bearer token errors)
 * - RFC 8628 Section 3.5 (Device flow errors)
 * - OpenID Connect Core 1.0 Section 3.1.2.6 (Authentication errors)
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-5.2
 * @see https://datatracker.ietf.org/doc/html/rfc6750#section-3.1
 * @module
 */

import { HttpError, type HttpErrorOptions } from "@udibo/http-error";

import { filterErrorHeaders } from "./_error-headers.ts";
import { hasUpstreamMark } from "./_upstream.ts";

/**
 * Problem Details extension members carried by every {@linkcode OAuth2Error}.
 *
 * These map the standard OAuth2 error response fields (RFC 6749 Section 5.2)
 * onto the error's `extensions` bag so they can be serialized in either the
 * OAuth2 error format or the RFC 9457 Problem Details format.
 */
export interface OAuth2ProblemDetailsExtensions {
  /** An ASCII error code. */
  error?: string;
  /** Human-readable error description. */
  error_description?: string;
  /** A URI identifying a human readable web page with information about the error. */
  error_uri?: string;
}

/**
 * Options for an OAuth2 error class: every {@linkcode HttpErrorOptions} member
 * but `message`, which is the constructor's first argument. A `status`,
 * `title` or extension given here replaces the class's default. `expose` has
 * no effect from status 500: a server error never sends its message. Give
 * `detail` to send a public description of one.
 */
export type OAuth2ErrorOptions<
  Extensions extends OAuth2ProblemDetailsExtensions =
    OAuth2ProblemDetailsExtensions,
> = Omit<HttpErrorOptions<Extensions>, "message">;

/**
 * Constructor type shared by every OAuth2 error class in this module: each
 * takes an optional internal message and {@linkcode OAuth2ErrorOptions} and
 * builds an {@linkcode OAuth2Error} with the class's status, title and
 * `error` code unless the options replace them.
 */
export type OAuth2ErrorClass<
  Extensions extends OAuth2ProblemDetailsExtensions =
    OAuth2ProblemDetailsExtensions,
> = {
  new <E extends Extensions = Extensions>(
    message?: string,
    options?: OAuth2ErrorOptions<E>,
  ): HttpError<E> & CheckRefusal;
  prototype: HttpError<Extensions>;
};

interface OAuth2ErrorDefaults<Extensions> {
  title: string;
  status?: number;
  extensions: Extensions;
}

function oauth2ErrorClass<Extensions extends OAuth2ProblemDetailsExtensions>(
  defaults: OAuth2ErrorDefaults<Extensions>,
): OAuth2ErrorClass<Extensions> {
  return class OAuth2ErrorWithDefaults<
    E extends Extensions = Extensions,
  > extends HttpError<E> {
    constructor(message?: string, options: OAuth2ErrorOptions<E> = {}) {
      const status = options.status ?? defaults.status ?? 500;
      super({
        ...options,
        message,
        status,
        expose: status < 500 ? options.expose : false,
        title: options.title ?? defaults.title,
        extensions: { ...defaults.extensions, ...options.extensions } as E,
      });
    }
  };
}

/**
 * An OAuth2 error: an {@linkcode HttpError} whose `extensions` carry the
 * OAuth2 error fields described by {@linkcode OAuth2ProblemDetailsExtensions}.
 * This is the common type for every error class in this module.
 */
export type OAuth2Error = HttpError<OAuth2ProblemDetailsExtensions> &
  CheckRefusal;

interface CheckRefusal {
  /** HTTP status of the refused permission check. */
  readonly upstreamStatus?: number;
  /** Short error identifier supplied by the endpoint. */
  readonly upstreamCode?: string;
  /** Unambiguous Retry-After delay in seconds. */
  readonly retryAfterSeconds?: number;
}
/**
 * The base OAuth2 error class, an {@linkcode HttpError} subclass that defaults
 * to the `server_error` code. Used as a catch-all and as the value-side
 * companion of the {@linkcode OAuth2Error} type; prefer a specific subclass
 * (e.g. {@linkcode InvalidRequestError}) when the condition is known.
 */
export const OAuth2Error: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "OAuth2 Error",
    extensions: {
      error: "server_error",
    },
  });

/**
 * Type guard for OAuth2 errors: true for any `HttpError` whose
 * `extensions.error` is set, whichever class constructed it.
 */
export function isOAuth2Error(value: unknown): value is OAuth2Error {
  return value instanceof HttpError && value.extensions.error !== undefined;
}

/**
 * True for an OAuth2 error that the library's own client raised: an error
 * another server reported (a token, introspection or revocation endpoint's
 * error response, an authorization callback's `error`) or one the client
 * raised about that exchange (a malformed response, an issuer or state
 * mismatch, a refused address, a timeout).
 *
 * Such an error describes the exchange with the upstream server, not the
 * caller's request, so a server boundary ({@linkcode toOAuth2Error}) answers
 * it as `server_error` and keeps it only as the unexposed `cause`. Its text can
 * come from the upstream, so treat it as untrusted in logs. The mark belongs
 * to the error object: a copy or a new error built from it is not marked.
 *
 * @example
 * ```ts
 * import { DirectClient, isUpstreamOAuth2Error } from "@udibo/oauth2/client";
 *
 * declare const client: DirectClient;
 * try {
 *   await client.refresh();
 * } catch (error) {
 *   if (isUpstreamOAuth2Error(error)) console.warn("the issuer refused");
 * }
 * ```
 */
export function isUpstreamOAuth2Error(value: unknown): value is OAuth2Error {
  return isOAuth2Error(value) && hasUpstreamMark(value);
}

/**
 * True for an OAuth2 error that the application or the library constructed
 * for this response: an {@linkcode isOAuth2Error} value that is not
 * {@linkcode isUpstreamOAuth2Error}. Only a local error is answered as
 * itself at a server boundary.
 *
 * @example
 * ```ts
 * import { InvalidGrantError, isLocalOAuth2Error } from "@udibo/oauth2/server";
 *
 * isLocalOAuth2Error(new InvalidGrantError("code expired")); // true
 * isLocalOAuth2Error(new Error("database down")); // false
 * ```
 */
export function isLocalOAuth2Error(value: unknown): value is OAuth2Error {
  return isOAuth2Error(value) && !hasUpstreamMark(value);
}

/**
 * Converts an arbitrary error into an {@link OAuth2Error}.
 *
 * This is the server boundary for errors the application's stores, hooks and
 * callbacks throw. It looks only at the outermost value, never through
 * `cause`. A local OAuth2 error ({@link isLocalOAuth2Error}) is returned as
 * the same object. Anything else, including an OAuth2 error the library's
 * client raised ({@link isUpstreamOAuth2Error}), is wrapped in a
 * {@link ServerError} with the original attached as the unexposed `cause`.
 *
 * An error that sets `extensions.error_uri` but no `type` gets `type` set to
 * the same URI — **mutating an OAuth2Error input in place** — so the RFC 9457
 * Problem Details format, which emits `type`, carries it. `type` is never
 * copied into `extensions.error_uri`, so a problem-details body does not repeat
 * it; the RFC 6749 error format emits `error_uri` from either field.
 *
 * A local error also loses, **in place**, every header `spec/errors.yaml` does
 * not allow on its code: only `Cache-Control`, `Pragma` and
 * `WWW-Authenticate`, plus `DPoP-Nonce` on `use_dpop_nonce` and `Retry-After`
 * on `temporarily_unavailable`, reach the response. A `Set-Cookie` or
 * `Location` set on an error is dropped.
 *
 * A plain `HttpError` with an OAuth2 code, status 500 or above and
 * `expose: true` has its exposed message replaced, **in place**, by the
 * default text for its status.
 */
export function toOAuth2Error(error: unknown): OAuth2Error {
  const oauth2Error = isLocalOAuth2Error(error)
    ? error
    : new ServerError(
        hasUpstreamMark(error) ? "upstream error" : "unexpected error",
        { cause: error },
      );

  if (oauth2Error.extensions.error_uri && !oauth2Error.type) {
    oauth2Error.type = oauth2Error.extensions.error_uri;
  }
  filterErrorHeaders(oauth2Error, oauth2Error.extensions.error ?? "");
  if (oauth2Error.expose && oauth2Error.status >= 500) {
    oauth2Error.expose = false;
    if (oauth2Error.detail === oauth2Error.message) {
      oauth2Error.detail = new HttpError({ status: oauth2Error.status }).detail;
    }
  }

  return oauth2Error;
}

/**
 * The request is missing a required parameter, includes an unsupported parameter value,
 * repeats a parameter, includes multiple credentials, utilizes more than one mechanism
 * for authenticating the client, or is otherwise malformed.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-5.2
 */
export const InvalidRequestError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Invalid Request",
    status: 400,
    extensions: {
      error: "invalid_request",
    },
  });

/**
 * Client authentication failed.
 *
 * The authorization server MAY return an HTTP 401 (Unauthorized) status code
 * to indicate which HTTP authentication schemes are supported.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-5.2
 */
export const InvalidClientError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Invalid Client",
    status: 401,
    extensions: {
      error: "invalid_client",
    },
  });

/**
 * The provided authorization grant or refresh token is invalid, expired, revoked,
 * does not match the redirection URI used in the authorization request, or was issued to another client.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-5.2
 */
export const InvalidGrantError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Invalid Grant",
    status: 400,
    extensions: {
      error: "invalid_grant",
    },
  });

/**
 * The authenticated client is not authorized to use this authorization grant type.
 *
 * Answers 400: RFC 6749 Section 5.2 reserves 401 and its `WWW-Authenticate`
 * challenge for `invalid_client`.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-5.2
 */
export const UnauthorizedClientError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Unauthorized Client",
    status: 400,
    extensions: {
      error: "unauthorized_client",
    },
  });

/**
 * The token type is not supported by the authorization server.
 *
 * Used by the revocation endpoint (RFC 7009) when the server doesn't
 * support revoking the presented token type.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc7009#section-2.2.1
 */
export const UnsupportedTokenTypeError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Unsupported Token Type",
    status: 400,
    extensions: {
      error: "unsupported_token_type",
    },
  });

/**
 * The authorization grant type is not supported by the authorization server.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-5.2
 */
export const UnsupportedGrantTypeError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Unsupported Grant Type",
    status: 400,
    extensions: {
      error: "unsupported_grant_type",
    },
  });

/**
 * The resource owner or authorization server denied the request.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1
 */
export const AccessDeniedError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Access Denied",
    status: 401,
    extensions: {
      error: "access_denied",
    },
  });

/**
 * The access token provided is expired, revoked, malformed, or invalid.
 *
 * Per RFC 6750, this error uses HTTP 401 status and should trigger
 * a WWW-Authenticate header with the "invalid_token" error code.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6750#section-3.1
 */
export const InvalidTokenError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Invalid Token",
    status: 401,
    extensions: {
      error: "invalid_token",
    },
  });

/**
 * The request requires higher privileges than provided by the access token.
 *
 * Per RFC 6750, this error uses HTTP 403 status and should trigger
 * a WWW-Authenticate header with the "insufficient_scope" error code
 * and optionally a "requiredScope" extension indicating required scope.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6750#section-3.1
 */
export const InsufficientScopeError: OAuth2ErrorClass<
  OAuth2ProblemDetailsExtensions & { requiredScope?: string }
> = oauth2ErrorClass<
  OAuth2ProblemDetailsExtensions & { requiredScope?: string }
>({
  title: "Insufficient Scope",
  status: 403,
  extensions: {
    error: "insufficient_scope",
  },
});

/**
 * The request requires an authorization the subject does not hold — a
 * permission, role, or organization context check failed on an otherwise
 * valid token. HTTP 403 with a bare `realm` challenge: RFC 6750 registers no
 * challenge code for this, so unlike {@link InsufficientScopeError} the
 * `WWW-Authenticate` header names no error — the body carries
 * `insufficient_permissions`.
 */
export const InsufficientPermissionsError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Insufficient Permissions",
    status: 403,
    extensions: {
      error: "insufficient_permissions",
    },
  });

/**
 * The authorization server does not support obtaining an authorization code using this method.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1
 */
export const UnsupportedResponseTypeError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Unsupported Response Type",
    status: 400,
    extensions: {
      error: "unsupported_response_type",
    },
  });

/**
 * The requested resource is missing, malformed or not allowed by the server's
 * resource policy (RFC 8707 section 2). Descriptions should not echo targets.
 */
export const InvalidTargetError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Invalid Target",
    status: 400,
    extensions: { error: "invalid_target" },
  });

/**
 * The DPoP proof sent with a token request is missing where the client
 * requires one, malformed, or fails validation (RFC 9449 §5).
 *
 * @see https://datatracker.ietf.org/doc/html/rfc9449#section-5
 */
export const InvalidDpopProofError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Invalid DPoP Proof",
    status: 400,
    extensions: { error: "invalid_dpop_proof" },
  });

/**
 * The DPoP proof must carry the server-provided nonce sent in this error's
 * `DPoP-Nonce` header (RFC 9449 §8). Retry with a proof that includes it.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc9449#section-8
 */
export const UseDpopNonceError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Use DPoP Nonce",
    status: 400,
    extensions: { error: "use_dpop_nonce" },
  });

/**
 * The requested scope is invalid, unknown, or malformed.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-5.2
 */
export const InvalidScopeError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Invalid Scope",
    status: 400,
    extensions: {
      error: "invalid_scope",
    },
  });

/**
 * The authorization server encountered an unexpected condition that prevented it from fulfilling the request.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1
 */
export const ServerError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Server Error",
    status: 500,
    extensions: {
      error: "server_error",
    },
  });

/**
 * The authorization server is currently unable to handle the request due to a temporary overloading or maintenance.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1
 */
export const TemporarilyUnavailableError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Temporarily Unavailable",
    status: 503,
    extensions: {
      error: "temporarily_unavailable",
    },
  });

/**
 * The authorization request is still pending user approval.
 *
 * Used in the device authorization flow (RFC 8628) when the user
 * has not yet authorized the request.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8628#section-3.5
 */
export const AuthorizationPendingError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Authorization Pending",
    status: 400,
    extensions: {
      error: "authorization_pending",
    },
  });

/**
 * The client is polling too frequently.
 *
 * Used in the device authorization flow (RFC 8628) when the client
 * polls faster than the allowed interval. The client should increase
 * its polling interval by 5 seconds.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8628#section-3.5
 */
export const SlowDownError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Slow Down",
    status: 400,
    extensions: {
      error: "slow_down",
    },
  });

/**
 * The device_code has expired.
 *
 * Used in the device authorization flow (RFC 8628) when the
 * device code expires before the user authorizes the request.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8628#section-3.5
 */
export const ExpiredTokenError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Expired Token",
    status: 400,
    extensions: {
      error: "expired_token",
    },
  });

/**
 * The authorization request requires the user to authenticate, and the server
 * cannot show a login page (`prompt=none`) or cannot re-authenticate the user
 * as `prompt=login` or `max_age` requires.
 *
 * @see https://openid.net/specs/openid-connect-core-1_0.html#AuthError
 */
export const LoginRequiredError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Login Required",
    status: 400,
    extensions: {
      error: "login_required",
    },
  });

/**
 * The authorization request requires the user's consent, and the server
 * cannot obtain it: `prompt=none` forbids the consent page, or `prompt=consent`
 * reached a server with no consent handler.
 *
 * @see https://openid.net/specs/openid-connect-core-1_0.html#AuthError
 */
export const ConsentRequiredError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Consent Required",
    status: 400,
    extensions: {
      error: "consent_required",
    },
  });

/**
 * The authorization request requires user interaction other than login or
 * consent, and `prompt=none` forbids showing it. Throw it from
 * `authenticateUser` or `handleConsent` for an interstitial the request
 * cannot skip.
 *
 * @see https://openid.net/specs/openid-connect-core-1_0.html#AuthError
 */
export const InteractionRequiredError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Interaction Required",
    status: 400,
    extensions: {
      error: "interaction_required",
    },
  });

/**
 * The user must choose among several accounts and the server cannot ask:
 * `prompt=none` with more than one signed-in account, or `prompt=select_account`
 * that the application cannot honor.
 *
 * @see https://openid.net/specs/openid-connect-core-1_0.html#AuthError
 */
export const AccountSelectionRequiredError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Account Selection Required",
    status: 400,
    extensions: {
      error: "account_selection_required",
    },
  });

/**
 * The authorization request carried a `request` object, which this server
 * does not support. The client sends the parameters as plain query or form
 * parameters instead.
 *
 * @see https://openid.net/specs/openid-connect-core-1_0.html#AuthError
 * @see https://www.rfc-editor.org/rfc/rfc9101#section-6.3
 */
export const RequestNotSupportedError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Request Not Supported",
    status: 400,
    extensions: {
      error: "request_not_supported",
    },
  });

/**
 * The authorization request carried a `request_uri`, which this server does
 * not support. The client sends the parameters as plain query or form
 * parameters instead.
 *
 * @see https://openid.net/specs/openid-connect-core-1_0.html#AuthError
 * @see https://www.rfc-editor.org/rfc/rfc9101#section-6.3
 */
export const RequestUriNotSupportedError: OAuth2ErrorClass =
  oauth2ErrorClass<OAuth2ProblemDetailsExtensions>({
    title: "Request URI Not Supported",
    status: 400,
    extensions: {
      error: "request_uri_not_supported",
    },
  });
