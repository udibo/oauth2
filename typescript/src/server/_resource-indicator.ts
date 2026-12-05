/** Single-resource syntax for opted-in resource-bound issuance. @module */
import {
  InvalidGrantError,
  InvalidTargetError,
  ServerError,
} from "../errors.ts";
import type { ClientInterface } from "../models/client.ts";
import type { AbstractScope } from "../models/scope.ts";
import type { RefreshToken, Token } from "../models/token.ts";
import type { TokenServiceInterface } from "./services/token.ts";

const PATH = /^(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[A-Fa-f0-9]{2})*$/;
const QUERY = /^(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[A-Fa-f0-9]{2})*$/;
const USER_INFO = /^(?:[A-Za-z0-9._~!$&'()*+,;=:-]|%[A-Fa-f0-9]{2})*$/;
const REG_NAME = /^(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[A-Fa-f0-9]{2})*$/;
const IP_FUTURE = /^v[0-9a-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+$/i;

function validAuthority(authority: string): boolean {
  const at = authority.indexOf("@");
  if (at !== authority.lastIndexOf("@")) return false;
  if (at !== -1 && !USER_INFO.test(authority.slice(0, at))) return false;
  const hostPort = authority.slice(at + 1);
  if (hostPort.startsWith("[")) {
    const end = hostPort.indexOf("]");
    if (end === -1 || !/^(?::[0-9]*)?$/.test(hostPort.slice(end + 1)))
      return false;
    const literal = hostPort.slice(1, end);
    if (IP_FUTURE.test(literal)) return true;
    try {
      // Native parsing validates an IPv6 literal; no lookup or request occurs.
      return new URL(`http://[${literal}]`).hostname.startsWith("[");
    } catch {
      return false;
    }
  }
  const colon = hostPort.lastIndexOf(":");
  return colon === -1
    ? REG_NAME.test(hostPort)
    : REG_NAME.test(hostPort.slice(0, colon)) &&
        /^[0-9]*$/.test(hostPort.slice(colon + 1));
}

function absoluteUri(value: string): boolean {
  const uri = /^[A-Za-z][A-Za-z0-9+.-]*:([^?#]*)(?:\?([^#]*))?$/.exec(value);
  if (!uri || (uri[2] !== undefined && !QUERY.test(uri[2]))) return false;
  let path = uri[1];
  if (path.startsWith("//")) {
    const slash = path.indexOf("/", 2);
    const authority = slash === -1 ? path.slice(2) : path.slice(2, slash);
    if (!validAuthority(authority)) return false;
    path = slash === -1 ? "" : path.slice(slash);
  }
  return PATH.test(path);
}

/**
 * Read zero or one absolute resource URI without a fragment, preserving its
 * exact spelling. Multiple values, including equal repeats, are refused.
 * Call only after opting into the single-resource policy.
 * @throws {InvalidTargetError} For an empty, repeated, non-string or malformed value.
 */
export function resourceIndicatorOf(
  parameters: Pick<FormData, "getAll"> | URLSearchParams,
): string | undefined {
  const values: readonly (string | File)[] = parameters.getAll("resource");
  if (values.length === 0) return undefined;
  const resource = values[0];
  if (
    values.length !== 1 ||
    typeof resource !== "string" ||
    !absoluteUri(resource)
  ) {
    throw new InvalidTargetError("invalid resource");
  }
  return resource;
}

/**
 * Refuse a token whose store lost, changed or invented its resource binding:
 * the saved result must carry `resource`, and a bound token must read back
 * bound through `getToken` and, when it has one, `getRefreshToken`. A refused
 * token is revoked on a best-effort basis before the error is thrown.
 * @throws {ServerError} When storage does not round-trip the binding.
 * @throws {InvalidGrantError} When a bound token is no longer found on the
 * read-back, as after a concurrent revocation.
 */
export async function assertStoredResource<
  Client extends ClientInterface,
  User,
  Scope extends AbstractScope,
>(
  tokenService: TokenServiceInterface<Client, User, Scope>,
  saved: Token<Client, User, Scope> | RefreshToken<Client, User, Scope>,
  resource: string | undefined,
): Promise<void> {
  const stored = await storedResource(tokenService, saved, resource);
  if (stored === "kept") return;
  try {
    await tokenService.revoke(saved.accessToken, "access_token");
  } catch (error) {
    console.error(
      "[@udibo/oauth2] could not revoke a token refused at its resource read-back:",
      error instanceof Error ? error.message : error,
    );
  }
  throw stored === "gone"
    ? new InvalidGrantError("grant was revoked")
    : new ServerError("token storage did not preserve resource");
}

async function storedResource<
  Client extends ClientInterface,
  User,
  Scope extends AbstractScope,
>(
  tokenService: TokenServiceInterface<Client, User, Scope>,
  saved: Token<Client, User, Scope> | RefreshToken<Client, User, Scope>,
  resource: string | undefined,
): Promise<"kept" | "changed" | "gone"> {
  if ((saved.resource ?? undefined) !== resource) return "changed";
  if (resource === undefined) return "kept";
  const access = await tokenService.getToken(saved.accessToken);
  if (!access) return "gone";
  if (access.resource !== resource) return "changed";
  const refreshToken = "refreshToken" in saved ? saved.refreshToken : undefined;
  if (!refreshToken) return "kept";
  const refresh = await tokenService.getRefreshToken(refreshToken);
  if (!refresh) return "gone";
  return refresh.resource === resource ? "kept" : "changed";
}

/**
 * The token service's resource policy when a grant enables resource
 * indicators, `undefined` when it does not.
 *
 * @throws {ServerError} When resource indicators are enabled and the token
 * service has no `acceptedResource`.
 */
export function resourcePolicyFor<
  Client extends ClientInterface,
  User,
  S extends AbstractScope,
>(
  resourceIndicators: boolean,
  tokenService: TokenServiceInterface<Client, User, S>,
): TokenServiceInterface<Client, User, S>["acceptedResource"] {
  if (!resourceIndicators) return undefined;
  if (!tokenService.acceptedResource) {
    throw new ServerError(
      "resourceIndicators requires tokenService.acceptedResource",
    );
  }
  return tokenService.acceptedResource;
}
