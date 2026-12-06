/**
 * The {@linkcode Secret} type for tokens, codes, client secrets and keys.
 *
 * @module
 */

/** What a secret prints as: `String`, template strings and `JSON.stringify`. */
export const SECRET_PLACEHOLDER = "[REDACTED]";

const INSPECTED = "Secret([REDACTED])";
const BRAND = Symbol.for("@udibo/oauth2/secret");
const encoder = new TextEncoder();

/**
 * Whether `value` is the text a {@linkcode Secret} prints instead of its
 * value. That text is never a valid secret: a store that saved a secret
 * without calling {@linkcode Secret.expose} holds it, so the library refuses
 * it as a presented credential before any store lookup.
 *
 * @example
 * ```ts
 * import { isSecretPlaceholder } from "@udibo/oauth2/server";
 *
 * isSecretPlaceholder("[REDACTED]"); // true
 * isSecretPlaceholder("2YotnFZFEjr1zCsicMWpAA"); // false
 * ```
 */
export function isSecretPlaceholder(value: unknown): boolean {
  return value === SECRET_PLACEHOLDER;
}

/**
 * A string that must not leak: an access or refresh token, an authorization,
 * device or one-time code, a client secret, a PKCE verifier, a session id or
 * a private key.
 *
 * `String(secret)`, template strings, `JSON.stringify` and `console.log` all
 * give a placeholder. Read the value with {@linkcode Secret.expose} and
 * compare with {@linkcode Secret.equals}, which runs in constant time for a
 * given length. The library exposes a secret only where the protocol needs
 * the value: a response body, a request it sends, or a store it hands the
 * model to. A store must call `expose()` when it persists a secret field and
 * wrap the stored value again when it reads one back.
 *
 * Wrapping checks at run time: a string becomes a secret, a secret from any
 * copy of this package is kept or rewrapped, and anything else throws
 * `TypeError`. The placeholder text itself is refused, so a row that was
 * saved without `expose()` fails when it is read back. An empty string is
 * allowed; {@linkcode Secret.isEmpty} reports it, and each site that needs a
 * value refuses it there.
 *
 * The value lives in a closure, so a secret keeps working when a reactive
 * framework or `Comlink` wraps it in a `Proxy`. `structuredClone` and
 * `postMessage` copy no value: the copy is a plain object, which
 * `Secret.from` refuses.
 *
 * @example Wrap and read a token
 * ```ts
 * import { Secret } from "@udibo/oauth2/server";
 *
 * const token = new Secret("2YotnFZFEjr1zCsicMWpAA");
 * console.log(`${token}`); // [REDACTED]
 * console.log(JSON.stringify({ token })); // {"token":"[REDACTED]"}
 * token.expose(); // "2YotnFZFEjr1zCsicMWpAA"
 * ```
 */
export class Secret {
  /**
   * The secret value. Call it only where the value must leave the process
   * or reach a store.
   *
   * @example
   * ```ts
   * import { Secret } from "@udibo/oauth2/server";
   *
   * new Secret("s3cr3t").expose(); // "s3cr3t"
   * ```
   */
  declare readonly expose: () => string;

  /**
   * Wraps `value`.
   *
   * @throws {TypeError} When `value` is not a string, or is the placeholder
   * text.
   */
  constructor(value: string) {
    if (typeof value !== "string") {
      throw new TypeError(`a secret must be a string, got ${describe(value)}`);
    }
    if (isSecretPlaceholder(value)) {
      throw new TypeError(
        `a secret cannot be "${SECRET_PLACEHOLDER}": that text is what a ` +
          "secret prints, so a store saved it without calling expose()",
      );
    }
    Object.defineProperty(this, "expose", { value: (): string => value });
  }

  /**
   * Wraps a string, or returns a secret unchanged. A secret made by another
   * copy of this package is rewrapped from its value.
   *
   * @throws {TypeError} When `value` is neither a string nor a secret, or is
   * the placeholder text.
   *
   * @example
   * ```ts
   * import { Secret } from "@udibo/oauth2/server";
   *
   * const secret = Secret.from("s3cr3t");
   * Secret.from(secret) === secret; // true
   * ```
   */
  static from(value: SecretInput): Secret {
    if (value instanceof Secret) return value;
    if (isBranded(value)) return new Secret(value.expose());
    return new Secret(value as string);
  }

  /**
   * Like {@linkcode Secret.from}, but passes `undefined` through.
   *
   * @example
   * ```ts
   * import { Secret } from "@udibo/oauth2/server";
   *
   * Secret.optional(undefined); // undefined
   * Secret.optional("s3cr3t")?.expose(); // "s3cr3t"
   * ```
   */
  static optional(value: SecretInput | undefined): Secret | undefined {
    return value === undefined ? undefined : Secret.from(value);
  }

  /**
   * Whether `value` is a secret from any copy of this package.
   *
   * @example
   * ```ts
   * import { Secret } from "@udibo/oauth2/server";
   *
   * Secret.is(new Secret("s3cr3t")); // true
   * Secret.is("s3cr3t"); // false
   * ```
   */
  static is(value: unknown): value is Secret {
    return value instanceof Secret || isBranded(value);
  }

  /** Whether the secret is the empty string. */
  get isEmpty(): boolean {
    return this.expose().length === 0;
  }

  /**
   * Compares with another secret or string in constant time for a given
   * length: the UTF-8 bytes are compared in full, never stopping early.
   *
   * @example
   * ```ts
   * import { Secret } from "@udibo/oauth2/server";
   *
   * new Secret("a").equals("a"); // true
   * new Secret("a").equals(new Secret("b")); // false
   * ```
   */
  equals(other: SecretInput): boolean {
    const a = encoder.encode(this.expose());
    const b = encoder.encode(Secret.from(other).expose());
    const length = Math.max(a.byteLength, b.byteLength);
    let difference = a.byteLength ^ b.byteLength;
    for (let i = 0; i < length; i++) {
      difference |= (a[i] ?? 0) ^ (b[i] ?? 0);
    }
    return difference === 0;
  }

  /** The placeholder `[REDACTED]`. */
  toString(): string {
    return SECRET_PLACEHOLDER;
  }

  /** The placeholder `[REDACTED]`, so `JSON.stringify` never writes the value. */
  toJSON(): string {
    return SECRET_PLACEHOLDER;
  }
}

Object.defineProperty(Secret.prototype, BRAND, { value: true });
for (const key of ["nodejs.util.inspect.custom", "Deno.customInspect"]) {
  Object.defineProperty(Secret.prototype, Symbol.for(key), {
    value: (): string => INSPECTED,
  });
}

/** A secret as a caller may pass it: a plain string or a {@linkcode Secret}. */
export type SecretInput = string | Secret;

function isBranded(value: unknown): value is Secret {
  return (
    typeof value === "object" &&
    value !== null &&
    (value as Record<symbol, unknown>)[BRAND] === true &&
    typeof (value as { expose?: unknown }).expose === "function"
  );
}

function describe(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "an array";
  return typeof value === "object" ? "an object" : typeof value;
}

/** Whether two optional secrets are both absent or hold the same value. */
export function sameSecret(
  a: Secret | undefined | null,
  b: Secret | undefined | null,
): boolean {
  if (a === undefined || a === null || b === undefined || b === null) {
    return (a ?? undefined) === (b ?? undefined);
  }
  return a.equals(b);
}
