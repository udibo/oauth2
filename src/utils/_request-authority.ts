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
 * produces on servers that build the URL from the target. A request with no
 * `Host` header, such as one built in process, has nothing to disagree with.
 *
 * @throws {InvalidRequestError} When the two disagree.
 */
export function assertRequestAuthority(request: Request): void {
  const host = request.headers.get("host");
  if (host !== null && !urlAuthorityMatchesHost(new URL(request.url), host)) {
    throw new InvalidRequestError(
      "request target names a different host than the Host header",
    );
  }
}
