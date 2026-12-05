/** Name/value pairs as scenarios read them: one occurrence is a string, repeats are an ordered list. */
export type Params = Record<string, string | string[]>;

/**
 * Collects URL query, fragment or form fields keeping each name exactly and
 * every value in order, so `a=1&a=2` reads as `{ a: ["1", "2"] }`.
 */
export function collectParams(entries: Iterable<[string, string]>): Params {
  const result: Params = {};
  for (const [key, value] of entries) {
    const current = result[key];
    result[key] = current === undefined ? value : [...(Array.isArray(current) ? current : [current]), value];
  }
  return result;
}
