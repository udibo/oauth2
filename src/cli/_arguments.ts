/**
 * An argument as an error message may repeat it: a value that looks like JSON
 * is likely a pasted key, so it is replaced by a placeholder.
 */
export function shownArgument(value: string): string {
  return looksLikeJson(value) ? "a JSON value (not shown)" : value;
}

/** Whether a command-line value starts like a JSON object or array. */
export function looksLikeJson(value: string): boolean {
  return /^\s*[[{]/.test(value);
}
