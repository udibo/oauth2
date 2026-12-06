const upstreamErrors = new WeakSet<object>();

/** Marks an error the library's client raised; see `isUpstreamOAuth2Error`. */
export function markUpstream<E>(error: E): E {
  if (typeof error === "object" && error !== null) upstreamErrors.add(error);
  return error;
}

export function hasUpstreamMark(error: unknown): boolean {
  return (
    typeof error === "object" && error !== null && upstreamErrors.has(error)
  );
}
