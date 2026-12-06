import { isLocalOAuth2Error, ServerError } from "../errors.ts";
import { rethrowCancellation } from "./_cancellation.ts";

/**
 * Runs application code at an endpoint whose answer the spec fixes
 * (PORTING.md rule 8): client authentication, introspection, revocation and
 * the client lookup before the authorization endpoint validates the redirect
 * URI. Resolves `undefined` when the code refuses with a local OAuth error
 * below 500, which the caller answers with its fixed answer. Any other
 * failure becomes `server_error` with the original as its `cause`; an abort
 * propagates.
 */
export async function fixedAnswer<T>(
  run: () => Promise<T>,
): Promise<{ value: T } | undefined> {
  try {
    return { value: await run() };
  } catch (error) {
    rethrowCancellation(error);
    if (isLocalOAuth2Error(error)) {
      if (error.status < 500) return undefined;
      if (error.extensions.error === "server_error") throw error;
    }
    throw new ServerError("unexpected error", { cause: error });
  }
}
