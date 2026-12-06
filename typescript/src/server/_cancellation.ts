/**
 * Rethrows an abort so it propagates as cancellation instead of becoming an
 * error response (PORTING.md rule 8.3). A timeout (`TimeoutError`) is a
 * failure, not a cancellation, and is converted like any other error.
 */
export function rethrowCancellation(error: unknown): void {
  if (
    typeof error === "object" &&
    error !== null &&
    (error as { name?: unknown }).name === "AbortError"
  ) {
    throw error;
  }
}
