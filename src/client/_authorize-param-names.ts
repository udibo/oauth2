export const CLIENT_OWNED_AUTHORIZE_PARAMS: readonly string[] = [
  "response_type",
  "client_id",
  "redirect_uri",
  "state",
  "code_challenge",
  "code_challenge_method",
  "scope",
  "nonce",
  "request",
  "request_uri",
];

const CLIENT_OWNED_AUTHORIZE_PARAM_SET: ReadonlySet<string> = new Set(
  CLIENT_OWNED_AUTHORIZE_PARAMS,
);

const AUTHORIZE_PARAM_NAME = /^[A-Za-z0-9_-]+$/;

/**
 * Why `DirectClient` refuses `name` as an extra authorize-parameter name:
 * `"malformed"` for any character other than letters, digits, `_` and `-`
 * (including the empty name), `"owned"` for a name the client sets itself,
 * matched case-insensitively, and `undefined` when it accepts the name.
 */
export function authorizeParamNameRefusal(
  name: string,
): "malformed" | "owned" | undefined {
  if (!AUTHORIZE_PARAM_NAME.test(name)) return "malformed";
  if (CLIENT_OWNED_AUTHORIZE_PARAM_SET.has(name.toLowerCase())) return "owned";
  return undefined;
}

/** Whether `DirectClient` owns `name` (case-insensitive) on the authorize URL. */
export function isClientOwnedAuthorizeParam(name: string): boolean {
  return CLIENT_OWNED_AUTHORIZE_PARAM_SET.has(name.toLowerCase());
}
