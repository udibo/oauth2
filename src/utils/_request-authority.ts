/**
 * Not part of the public API. Checks, for the framework adapters, that the
 * URL a request was given names the host its `Host` header names.
 *
 * @module
 */

import { InvalidRequestError } from "../errors.ts";

const DEFAULT_PORTS: Record<string, string> = {
  "http:": "80",
  "https:": "443",
};

/**
 * Whether `url`'s authority is the one `host`, a `Host` header value, names.
 * The comparison ignores case and accepts a `Host` that spells out the
 * scheme's default port.
 */
export function urlAuthorityMatchesHost(url: URL, host: string): boolean {
  const named = host.toLowerCase();
  return (
    named === url.host ||
    (url.port === "" && named === `${url.host}:${DEFAULT_PORTS[url.protocol]}`)
  );
}

/**
 * Refuses a request whose URL names another authority than its `Host`
 * header, as an absolute-form request target (`GET http://other/ HTTP/1.1`)
 * produces on servers that build the URL from the target. Only the host and
 * port are compared, never the scheme.
 *
 * `wireTarget` is the request target as read off the socket, when the server
 * exposes it. An absolute-form one with no `Host` header (HTTP/1.0 permits
 * that) is refused, since the URL's authority then came from the target
 * alone. Without `wireTarget`, as for a request built in process, a request
 * with no `Host` header has nothing to disagree with.
 *
 * @throws {InvalidRequestError} When the two disagree, or when an
 * absolute-form `wireTarget` arrives with no `Host` header.
 */
export function assertRequestAuthority(
  request: Request,
  wireTarget?: string,
): void {
  const host = request.headers.get("host");
  if (host === null) {
    if (wireTarget !== undefined && !wireTarget.startsWith("/")) {
      throw new InvalidRequestError(
        "request target names a host but the request has no Host header",
      );
    }
    return;
  }
  if (!urlAuthorityMatchesHost(new URL(request.url), host)) {
    throw new InvalidRequestError(
      "request target names a different host than the Host header",
    );
  }
}
