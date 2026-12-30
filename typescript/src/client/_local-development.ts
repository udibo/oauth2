/** Require the original spelling as well as a valid parsed HTTP(S) URL. */
export function localDevelopmentUrl(value: string, option: string): URL {
  const authority = /^https?:\/\/([^/?#]*)/i.exec(value)?.[1];
  if (authority && /^localhost(?::[0-9]+)?$/i.test(authority)) {
    throw new TypeError(
      "Use 127.0.0.1 or [::1] instead of localhost for local development.",
    );
  }
  if (
    authority &&
    /^(?:127\.0\.0\.1|\[::1\])(?::[0-9]+)?$/.test(authority) &&
    !/[\\\s]/.test(value) &&
    URL.canParse(value)
  ) {
    const parsed = new URL(value);
    if (parsed.hostname === "127.0.0.1" || parsed.hostname === "[::1]") {
      return parsed;
    }
  }
  throw new TypeError(
    `localDevelopment requires ${option} to be an HTTP or HTTPS URL on 127.0.0.1 or [::1].`,
  );
}
