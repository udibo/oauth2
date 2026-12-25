export class KeyedLocks {
  readonly #tails = new Map<string, Promise<void>>();

  async hold<T>(key: string, critical: () => Promise<T>): Promise<T> {
    const previous = this.#tails.get(key) ?? Promise.resolve();
    const released = Promise.withResolvers<void>();
    const tail = previous.then(() => released.promise);
    this.#tails.set(key, tail);
    await previous;
    try {
      return await critical();
    } finally {
      released.resolve();
      if (this.#tails.get(key) === tail) this.#tails.delete(key);
    }
  }
}
