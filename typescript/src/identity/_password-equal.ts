/** Compare equal-length password digests with a native timing-safe primitive. */
export async function passwordDigestsEqual(
  left: Uint8Array,
  right: Uint8Array,
): Promise<boolean> {
  // Workers exposes this on SubtleCrypto even with Node compatibility off.
  const subtle = crypto.subtle as SubtleCrypto & {
    timingSafeEqual?: (a: Uint8Array, b: Uint8Array) => boolean;
  };
  if (typeof subtle.timingSafeEqual === "function") {
    return subtle.timingSafeEqual(left, right);
  }
  const { timingSafeEqual } = await import("node:crypto");
  return timingSafeEqual(left, right);
}
