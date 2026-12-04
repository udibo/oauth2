/**
 * An argument as an error message may repeat it. Only a short value of plain
 * characters, such as a flag, an algorithm name or a number, is repeated;
 * anything else may be a pasted key and is replaced by a placeholder.
 */
export function shownArgument(value: string): string {
  return /^[\w.+-]{1,32}$/.test(value) ? value : "(not shown)";
}

/** Whether a command-line value starts like a JSON object or array. */
export function looksLikeJson(value: string): boolean {
  return /^\s*[[{]/.test(value);
}
