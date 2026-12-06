export const RENAMES: Record<string, string>;
export function mapArguments(
  name: string,
  args: string[],
  rename?: (text: string) => string,
  need?: (word: string) => string | undefined,
): (string | undefined)[] | undefined;
export function migrate(src: string): { text: string; notes: string[] };
