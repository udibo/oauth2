export function fakeSessionStorage(): {
  storage: Storage;
  entries: Map<string, string>;
} {
  const entries = new Map<string, string>();
  const storage = {
    get length(): number {
      return entries.size;
    },
    getItem: (key: string) => entries.get(key) ?? null,
    setItem: (key: string, value: string) => {
      entries.set(key, value);
    },
    removeItem: (key: string) => {
      entries.delete(key);
    },
    clear: () => entries.clear(),
    key: (index: number) => Array.from(entries.keys())[index] ?? null,
  };
  return { storage: storage as Storage, entries };
}
