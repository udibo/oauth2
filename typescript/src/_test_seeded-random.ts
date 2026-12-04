import { vi } from "vitest";

/**
 * Makes Web Crypto's `getRandomValues` and `randomUUID` deterministic for one
 * test, so two runs with the same seed draw the same codes, ids and secrets.
 * Library code takes randomness only from those two calls, and only tests
 * can replace them, so production randomness has no seam to weaken. Declare
 * it with `using` so the real source returns when the test ends.
 */
export class SeededRandom implements Disposable {
  #state: number;
  #spies: Disposable[];

  constructor(seed: number) {
    this.#state = seed >>> 0 || 1;
    this.#spies = [
      vi
        .spyOn(crypto, "getRandomValues")
        .mockImplementation(<T extends ArrayBufferView | null>(array: T): T => {
          if (array) this.#fill(array);
          return array;
        }),
      vi.spyOn(crypto, "randomUUID").mockImplementation(() => this.#uuid()),
    ];
  }

  #next(): number {
    let x = this.#state;
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    this.#state = x >>> 0;
    return this.#state;
  }

  #fill(view: ArrayBufferView): void {
    const bytes = new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
    for (let index = 0; index < bytes.length; index++) {
      bytes[index] = this.#next() & 0xff;
    }
  }

  #uuid(): `${string}-${string}-${string}-${string}-${string}` {
    const bytes = new Uint8Array(16);
    this.#fill(bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0"));
    return `${hex.slice(0, 4).join("")}-${hex.slice(4, 6).join("")}-${hex
      .slice(6, 8)
      .join("")}-${hex.slice(8, 10).join("")}-${hex.slice(10).join("")}`;
  }

  [Symbol.dispose](): void {
    for (const spy of this.#spies) spy[Symbol.dispose]();
  }
}
