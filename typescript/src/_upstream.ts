const UPSTREAM = Symbol.for("@udibo/oauth2.upstream");

/**
 * Marks an error the library's client raised; see `isUpstreamOAuth2Error`.
 * The mark is a non-enumerable property under a registered symbol, so two
 * copies of the library in one process (separate entry-point bundles, npm and
 * JSR) read each other's marks. A frozen error cannot carry it and stays
 * local.
 */
export function markUpstream<E>(error: E): E {
  if (
    typeof error === "object" &&
    error !== null &&
    !Object.hasOwn(error, UPSTREAM) &&
    Object.isExtensible(error)
  ) {
    Object.defineProperty(error, UPSTREAM, { value: true });
  }
  return error;
}

export function hasUpstreamMark(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    Object.getOwnPropertyDescriptor(error, UPSTREAM)?.value === true
  );
}
