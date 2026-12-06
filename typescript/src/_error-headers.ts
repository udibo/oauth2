interface WithHeaders {
  readonly headers: Headers;
}

/** Headers `spec/errors.yaml` lists under `responses`, which an endpoint sets on its own error responses. */
export const RESPONSE_ERROR_HEADERS: readonly string[] = [
  "cache-control",
  "pragma",
  "www-authenticate",
];

/** Headers `spec/errors.yaml` lets an error of a code carry by itself. */
export const CODE_ERROR_HEADERS: Readonly<Record<string, readonly string[]>> = {
  temporarily_unavailable: ["retry-after"],
  use_dpop_nonce: ["dpop-nonce"],
};

/** Removes every header `spec/errors.yaml` does not allow on an error of this code. */
export function filterErrorHeaders(error: WithHeaders, code: string): void {
  const allowed = new Set([
    "content-type",
    ...RESPONSE_ERROR_HEADERS,
    ...(CODE_ERROR_HEADERS[code] ?? []),
  ]);
  const names = new Set([...error.headers.keys()]);
  for (const name of names) {
    if (!allowed.has(name.toLowerCase())) error.headers.delete(name);
  }
}
