/**
 * Reads the `error` auth-param of one scheme's `WWW-Authenticate` challenge
 * (RFC 9110 §11.2), the rule every language's client shares.
 *
 * @module
 */

/**
 * Whether the challenge for `scheme` carries `error=code` (token or
 * quoted-string form). Challenges are split only outside quoted strings, so a
 * description that mentions a code, or another scheme's `error`, never
 * matches.
 */
export function reportsChallengeError(
  header: string | null | undefined,
  scheme: string,
  code: string,
): boolean {
  let line = header ?? "";
  let active = false;
  const wanted = scheme.toLowerCase();
  while (line.length > 0) {
    let n = 0;
    let quoted = false;
    let escaped = false;
    for (; n < line.length; n++) {
      const c = line[n];
      if (escaped) {
        escaped = false;
        continue;
      }
      if (quoted && c === "\\") {
        escaped = true;
        continue;
      }
      if (c === '"') quoted = !quoted;
      if (c === "," && !quoted) break;
    }
    if (quoted) return false;
    let field = line.slice(0, n).trim();
    line = n === line.length ? "" : line.slice(n + 1);
    const i = field.search(/[ \t=]/);
    if (i < 0) {
      active = false;
      continue;
    }
    const name = field.slice(0, i);
    const rest = field.slice(i).trim();
    if (!rest.startsWith("=")) {
      active = name.toLowerCase() === wanted;
      field = rest;
    }
    const eq = field.indexOf("=");
    if (eq < 0 || !active) continue;
    if (field.slice(0, eq).trim().toLowerCase() !== "error") continue;
    const value = field.slice(eq + 1).trim();
    if (value === code || value === `"${code}"`) return true;
  }
  return false;
}
