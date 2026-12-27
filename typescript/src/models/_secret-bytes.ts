import { SECRET_PLACEHOLDER } from "./secret.ts";

/** Keep a private copy of key bytes. Only an explicit read makes a copy. */
export class SecretBytes {
  declare readonly expose: () => Uint8Array;

  constructor(value: Uint8Array) {
    const bytes = new Uint8Array(value);
    Object.defineProperty(this, "expose", {
      value: (): Uint8Array => bytes.slice(),
    });
  }

  toString(): string {
    return SECRET_PLACEHOLDER;
  }

  toJSON(): string {
    return SECRET_PLACEHOLDER;
  }
}

for (const key of ["nodejs.util.inspect.custom", "Deno.customInspect"]) {
  Object.defineProperty(SecretBytes.prototype, Symbol.for(key), {
    value: (): string => "SecretBytes([REDACTED])",
  });
}
