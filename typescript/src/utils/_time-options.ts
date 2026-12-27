/** Reject legacy options before falling back to a default or changing state. */
export function rejectLegacyTime(
  options: object,
  key: string,
  suffix = "Seconds",
): void {
  if (key in options) {
    throw new TypeError(`Use ${key}${suffix} instead of ${key}`);
  }
}
