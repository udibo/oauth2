/**
 * Not part of the public API. The guarded request/response path the clients'
 * calls to the authorization server (and `BffClient`'s session probe) share:
 * deadline, redirect refusal, bounded read, JSON validation, and RFC 6749 §5.2
 * error mapping to a typed {@link OAuth2Error}.
 *
 * @module
 */

import {
  AccessDeniedError,
  AccountSelectionRequiredError,
  AuthorizationPendingError,
  ConsentRequiredError,
  ExpiredTokenError,
  InsufficientScopeError,
  InteractionRequiredError,
  InvalidClientError,
  InvalidDpopProofError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  InvalidTokenError,
  LoginRequiredError,
  type OAuth2Error,
  OAuth2Error as OAuth2ErrorClass,
  type OAuth2ErrorClass as OAuth2ErrorClassType,
  RequestNotSupportedError,
  RequestUriNotSupportedError,
  ServerError,
  SlowDownError,
  TemporarilyUnavailableError,
  UnauthorizedClientError,
  UnsupportedGrantTypeError,
  UnsupportedResponseTypeError,
  UnsupportedTokenTypeError,
  UseDpopNonceError,
} from "../errors.ts";
import { markUpstream } from "../_upstream.ts";
import { packageDeadlineSignal } from "../utils/_default-fetch.ts";
import { sanitizeProviderText } from "../utils/text.ts";

/** Response bytes accepted from an endpoint before the call is refused. */
export const MAX_RESPONSE_BYTES: number = 64 * 1024;

/** Wall-clock budget for one call, covering the connect and the body read. */
export const REQUEST_TIMEOUT_MS = 10_000;

/** Default budget for one JWKS or discovery fetch by a token reader. */
export const JWKS_FETCH_TIMEOUT_MS = 5_000;

const ERROR_CLASS_BY_CODE: Record<string, OAuth2ErrorClassType> = {
  access_denied: AccessDeniedError,
  account_selection_required: AccountSelectionRequiredError,
  authorization_pending: AuthorizationPendingError,
  consent_required: ConsentRequiredError,
  expired_token: ExpiredTokenError,
  insufficient_scope: InsufficientScopeError,
  interaction_required: InteractionRequiredError,
  invalid_client: InvalidClientError,
  invalid_dpop_proof: InvalidDpopProofError,
  invalid_grant: InvalidGrantError,
  invalid_request: InvalidRequestError,
  invalid_scope: InvalidScopeError,
  invalid_token: InvalidTokenError,
  login_required: LoginRequiredError,
  request_not_supported: RequestNotSupportedError,
  request_uri_not_supported: RequestUriNotSupportedError,
  server_error: ServerError,
  slow_down: SlowDownError,
  temporarily_unavailable: TemporarilyUnavailableError,
  unauthorized_client: UnauthorizedClientError,
  unsupported_grant_type: UnsupportedGrantTypeError,
  unsupported_response_type: UnsupportedResponseTypeError,
  unsupported_token_type: UnsupportedTokenTypeError,
  use_dpop_nonce: UseDpopNonceError,
};

/**
 * The typed error class for an OAuth2 or OpenID Connect error code, or the
 * generic `OAuth2Error` for a code without one.
 */
export function errorClassForCode(code: string): OAuth2ErrorClassType {
  return Object.hasOwn(ERROR_CLASS_BY_CODE, code)
    ? ERROR_CLASS_BY_CODE[code]
    : OAuth2ErrorClass;
}

/** How a call describes itself in an error message, e.g. `"token endpoint"`. */
export type Endpoint = string;

/** How {@link sendGuarded} treats a `3xx`. */
export type RedirectPolicy = "refuse" | "same-origin";

const MAX_SAME_ORIGIN_REDIRECTS = 10;

/**
 * Sends one request with a deadline.
 *
 * With the default `"refuse"` policy a `3xx` throws rather than being
 * followed: these requests carry client credentials, an authorization code, a
 * refresh token, or a bearer token, and replaying any of them at whatever host
 * the response names would hand the secret to that host. Discovery passes
 * `"follow"` — it sends no credential, and the mix-up it could otherwise
 * enable is closed by validating the `issuer` the document reports.
 *
 * @param fetchImpl The client's resolved `fetch`.
 * @param url Where to send it.
 * @param init Request options; `redirect` and `signal` are supplied here. A
 * caller-supplied `signal` is honoured *in addition to* the deadline.
 * @param what The endpoint's name, for error messages.
 * @param options `redirect` policy and `timeoutMs` deadline.
 * @returns The response, which may still be a non-OK status.
 * @throws {TemporarilyUnavailableError} when the request cannot be made or its
 * response headers do not arrive before the deadline; `cause` is the
 * transport failure.
 * @throws {ServerError} when the endpoint answers with a redirect that the
 * policy does not follow.
 */
export async function sendGuarded(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  what: Endpoint,
  options: { redirect?: RedirectPolicy; timeoutMs?: number } = {},
): Promise<Response> {
  const redirect: RedirectPolicy = options.redirect ?? "refuse";
  const deadline = AbortSignal.timeout(options.timeoutMs ?? REQUEST_TIMEOUT_MS);
  const origin = new URL(url).origin;
  let target = url;
  for (let redirects = 0; ; redirects++) {
    let res: Response;
    try {
      res = await fetchImpl(target, {
        ...init,
        redirect: "manual",
        signal: packageDeadlineSignal(deadline, init.signal),
      });
    } catch (error) {
      throw markUpstream(
        new TemporarilyUnavailableError(
          `could not reach the ${what} (${describeError(error)})`,
          { cause: error },
        ),
      );
    }
    if (res.type === "opaqueredirect" && redirect === "same-origin") {
      return await followInBrowser(
        fetchImpl,
        target,
        init,
        deadline,
        what,
        origin,
      );
    }
    if (res.status < 300 || res.status >= 400) return res;
    const next =
      redirect === "same-origin" && redirects < MAX_SAME_ORIGIN_REDIRECTS
        ? sameOriginLocation(res, target, origin)
        : undefined;
    await res.body?.cancel();
    if (next === undefined) {
      throw markUpstream(
        new ServerError(
          redirect === "refuse"
            ? `the ${what} answered with a redirect (HTTP ${res.status}), which this ` +
                `client refuses to follow — replaying the request to another host ` +
                `would leak the credentials it carries`
            : `the ${what} answered with a redirect (HTTP ${res.status}) the client ` +
                `could not follow: it follows a redirect only within the issuer's origin`,
        ),
      );
    }
    target = next;
  }
}

async function followInBrowser(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  deadline: AbortSignal,
  what: Endpoint,
  origin: string,
): Promise<Response> {
  let res: Response;
  try {
    res = await fetchImpl(url, {
      ...init,
      redirect: "follow",
      signal: packageDeadlineSignal(deadline, init.signal),
    });
  } catch (error) {
    throw markUpstream(
      new TemporarilyUnavailableError(
        `could not reach the ${what} (${describeError(error)})`,
        { cause: error },
      ),
    );
  }
  if (res.redirected && new URL(res.url).origin !== origin) {
    await res.body?.cancel();
    throw markUpstream(
      new ServerError(
        `the ${what} redirected to another origin, which the client refuses: ` +
          `it follows a redirect only within the issuer's origin`,
      ),
    );
  }
  return res;
}

function sameOriginLocation(
  res: Response,
  base: string,
  origin: string,
): string | undefined {
  const location = res.headers.get("location");
  if (location === null) return undefined;
  try {
    const next = new URL(location, base);
    return next.origin === origin ? next.href : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Reads a response as a JSON object, refusing anything else.
 *
 * A non-OK status becomes the typed {@link OAuth2Error} the body names, or a
 * {@link ServerError} carrying the status when it names nothing.
 *
 * @param res The response from {@link sendGuarded}.
 * @param what The endpoint's name, for error messages.
 * @returns The parsed JSON object.
 * @throws {TemporarilyUnavailableError} on a `2xx` whose body stops arriving
 * within the size cap — the deadline fires or the connection drops mid-body.
 * @throws {OAuth2Error} on a non-OK status, an oversized body, a body that is
 * not valid JSON, or JSON that is not an object.
 */
export async function receiveJson(
  res: Response,
  what: Endpoint,
): Promise<Record<string, unknown>> {
  const body = await readBounded(res);

  if (!res.ok) throw errorFromBody(res, safeParse(body.text), what, body.text);

  if (body.truncated) {
    throw markUpstream(
      new ServerError(
        `the ${what} response exceeded ${MAX_RESPONSE_BYTES} bytes — refusing ` +
          `to parse a response this large`,
      ),
    );
  }

  if (body.interrupted) {
    throw markUpstream(
      new TemporarilyUnavailableError(
        `the ${what} response body did not arrive in full ` +
          `(${describeError(body.interrupted.cause)})`,
        { cause: body.interrupted.cause },
      ),
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(body.text);
  } catch (error) {
    throw markUpstream(
      new ServerError(
        `the ${what} returned ${describeMediaType(res)} that was not valid ` +
          `JSON (${describeError(error)})`,
        { cause: error },
      ),
    );
  }
  if (!isJsonObject(parsed)) {
    throw markUpstream(
      new ServerError(
        `the ${what} returned ${describeJsonValue(parsed)} where a JSON ` +
          `object was required`,
      ),
    );
  }
  return parsed;
}

/**
 * Turns a non-OK response into the typed error its body names. Use for
 * endpoints whose success case carries no JSON (RFC 7009 revocation).
 *
 * @param res A non-OK response from {@link sendGuarded}.
 * @param what The endpoint's name, for error messages.
 * @returns The error to throw.
 */
export async function errorFromResponse(
  res: Response,
  what: Endpoint,
): Promise<OAuth2Error> {
  const body = await readBounded(res);
  return errorFromBody(res, safeParse(body.text), what, body.text);
}

/**
 * Enforces RFC 6749 §5.2 on a token response that arrived with a `2xx`.
 *
 * A server may report a failure in the body of a `200`; and a body with no
 * usable `access_token` is not a token response no matter what it says. Both
 * must throw here, because the alternative is persisting a bundle whose
 * `accessToken` is `undefined` and then sending every subsequent request with
 * no `Authorization` header at all.
 *
 * @param body The parsed token-endpoint response.
 * @param what The endpoint's name, for error messages.
 * @throws {OAuth2Error} when the body reports an error, carries no non-empty
 * string `access_token`, has a `scope` that is not a string, an empty or
 * non-string `refresh_token` or `id_token`, or an `expires_in` that is not a
 * non-negative integer (RFC 6749 §5.1).
 */
export function assertTokenResponse(
  body: Record<string, unknown>,
  what: Endpoint,
): void {
  const reported = reportedError(body);
  if (reported) throw buildError(reported);
  const accessToken = body.access_token;
  if (typeof accessToken !== "string" || accessToken.length === 0) {
    throw markUpstream(
      new ServerError(
        `the ${what} returned a success response with no "access_token"`,
      ),
    );
  }
  if (
    "id_token" in body &&
    (typeof body.id_token !== "string" || body.id_token.length === 0)
  ) {
    throw markUpstream(
      new ServerError(`the ${what} returned an id_token that did not verify`),
    );
  }
  if (
    "token_type" in body &&
    (typeof body.token_type !== "string" ||
      !/^(?:Bearer|DPoP)$/i.test(body.token_type))
  ) {
    throw markUpstream(
      new ServerError(`the ${what} returned an invalid "token_type"`),
    );
  }
  for (const field of ["refresh_token", "scope"]) {
    const value = body[field];
    if (
      field in body &&
      (typeof value !== "string" || (field !== "scope" && value.length === 0))
    ) {
      throw markUpstream(
        new ServerError(`the ${what} returned an invalid "${field}"`),
      );
    }
  }
  const expiresIn = body.expires_in;
  if (
    "expires_in" in body &&
    (typeof expiresIn !== "number" ||
      !Number.isSafeInteger(expiresIn) ||
      expiresIn < 0)
  ) {
    throw markUpstream(
      new ServerError(`the ${what} returned an invalid "expires_in"`),
    );
  }
}

/**
 * Requires a named non-empty string field on a `2xx` response body, and
 * rejects a body that reports an OAuth2 error alongside its `200`.
 *
 * @param body The parsed response.
 * @param field The field the caller cannot proceed without.
 * @param what The endpoint's name, for error messages.
 * @throws {OAuth2Error} when the body reports an error or lacks the field.
 */
export function assertField(
  body: Record<string, unknown>,
  field: string,
  what: Endpoint,
): void {
  const reported = reportedError(body);
  if (reported) throw buildError(reported);
  const value = body[field];
  if (typeof value !== "string" || value.length === 0) {
    throw markUpstream(
      new ServerError(
        `the ${what} returned a success response with no "${field}"`,
      ),
    );
  }
}

interface BoundedBody {
  text: string;
  truncated: boolean;
  interrupted?: { cause: unknown };
}

/** Read an optional check error without trusting a partial or oversized body. */
export async function checkErrorCode(
  res: Response,
): Promise<string | undefined> {
  // A server may refuse before sending a body. Do not wait for an untyped open stream.
  if (
    !res.headers.get("content-type")?.includes("json") &&
    !res.headers.has("content-length")
  ) {
    await res.body?.cancel().catch(() => undefined);
    return undefined;
  }
  const body = await readBounded(res);
  if (body.interrupted || body.truncated) return undefined;
  const value = safeParse(body.text);
  const code = isJsonObject(value) ? value.error : undefined;
  return typeof code === "string" && /^[a-zA-Z0-9_.-]{1,128}$/.test(code)
    ? code
    : undefined;
}

async function readBounded(res: Response): Promise<BoundedBody> {
  if (!res.body) return { text: "", truncated: false };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (size + value.byteLength > MAX_RESPONSE_BYTES) {
        const room = MAX_RESPONSE_BYTES - size;
        if (room > 0) {
          chunks.push(value.subarray(0, room));
          size += room;
        }
        truncated = true;
        break;
      }
      chunks.push(value);
      size += value.byteLength;
    }
  } catch (cause) {
    return { text: decode(chunks, size), truncated, interrupted: { cause } };
  } finally {
    await reader.cancel().catch(() => {});
  }
  return { text: decode(chunks, size), truncated };
}

function decode(chunks: Uint8Array[], size: number): string {
  const buffer = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    buffer.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(buffer);
}

interface ReportedError {
  error: string;
  description?: string;
  uri?: string;
}

function reportedError(value: unknown): ReportedError | null {
  if (!isJsonObject(value)) return null;
  const error = value.error;
  if (typeof error !== "string" || error.length === 0) return null;
  return {
    error: sanitizeProviderText(error),
    description:
      typeof value.error_description === "string"
        ? sanitizeProviderText(value.error_description)
        : undefined,
    uri:
      typeof value.error_uri === "string"
        ? sanitizeProviderText(value.error_uri)
        : undefined,
  };
}

function buildError(reported: ReportedError, status?: number): OAuth2Error {
  const ErrorClass = errorClassForCode(reported.error);
  return markUpstream(
    new ErrorClass(reported.description ?? reported.error, {
      status: status !== undefined && status >= 400 ? status : undefined,
      extensions: {
        error: reported.error,
        error_description: reported.description,
        error_uri: reported.uri,
      },
    }),
  );
}

function scanErrorCode(text: string): ReportedError | null {
  const match = /"error"\s*:\s*"([a-z_]{1,64})"/.exec(text);
  return match ? { error: match[1] } : null;
}

function errorFromBody(
  res: Response,
  parsed: unknown,
  what: Endpoint,
  raw = "",
): OAuth2Error {
  const reported = reportedError(parsed) ?? scanErrorCode(raw);
  if (reported) return buildError(reported, res.status);
  return markUpstream(
    new ServerError(
      `${what}: HTTP ${res.status}`,
      res.status >= 400 ? { status: res.status } : undefined,
    ),
  );
}

function safeParse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

export function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function describeJsonValue(value: unknown): string {
  if (value === null) return "JSON null";
  if (Array.isArray(value)) return "a JSON array";
  return `a JSON ${typeof value}`;
}

function describeMediaType(res: Response): string {
  const contentType = sanitizeProviderText(
    res.headers.get("content-type")?.split(";")[0] ?? "",
  );
  return contentType ? `a "${contentType}" response` : "a response";
}

function describeError(error: unknown): string {
  if (error instanceof Error) {
    if (error.name === "TimeoutError") return "timed out";
    return sanitizeProviderText(error.message);
  }
  return sanitizeProviderText(String(error));
}
