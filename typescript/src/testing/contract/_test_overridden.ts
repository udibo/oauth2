export type Overrides<T> = { [K in keyof T]?: T[K] | undefined };

export function overridden<T extends object>(
  target: T,
  overrides: Overrides<T>,
): T {
  return new Proxy(target, {
    get(store, prop) {
      if (Object.hasOwn(overrides, prop)) {
        return overrides[prop as keyof T];
      }
      const value = Reflect.get(store, prop, store);
      return typeof value === "function" ? value.bind(store) : value;
    },
  });
}
