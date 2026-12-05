import type { AuthRequestStorage } from "./storage.ts";

/**
 * Returns `storage` once it has the required `take`, so a store written for
 * the interface before `take` was required fails with a message naming it.
 * @throws {TypeError} When `storage.take` is not a function.
 */
export function withTake<T extends AuthRequestStorage | undefined>(
  storage: T,
): T {
  if (storage !== undefined && typeof storage.take !== "function") {
    throw new TypeError(
      "authRequestStorage must implement take(state), which returns the " +
        "record and removes it in one atomic step",
    );
  }
  return storage;
}
