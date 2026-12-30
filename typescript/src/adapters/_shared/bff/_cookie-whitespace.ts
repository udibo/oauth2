/**
 * Cookie header whitespace.
 *
 * @module
 */

function isCookieWhitespace(character: string | undefined): boolean {
  return character === " " || character === "\t";
}

/**
 * `value` without the spaces and tabs around it. Other whitespace stays, which
 * `String.prototype.trim` would remove.
 */
export function trimCookieWhitespace(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && isCookieWhitespace(value[start])) start++;
  while (end > start && isCookieWhitespace(value[end - 1])) end--;
  return value.slice(start, end);
}
