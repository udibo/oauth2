/** NQCHAR as defined in RFC 6749. */
export const NQCHAR: RegExp = /[\x21\x23-\x5b\x5d-\x7e]/;

/** Regex for validating a scope string. */
export const SCOPE: RegExp = new RegExp(
  `^(?:(?:${NQCHAR.source}+)(?: ${NQCHAR.source}+)*)?$`,
);

/**
 * Regex for extracting scope tokens with `String.prototype.match` or
 * `matchAll`. It has the global flag, so `test` and `exec` on it carry
 * `lastIndex` between calls; use {@linkcode SCOPE} to validate a string.
 */
export const SCOPE_TOKEN: RegExp = new RegExp(`${NQCHAR.source}+`, "g");

const SINGLE_TOKEN: RegExp = new RegExp(`^${NQCHAR.source}+$`);

/**
 * Thrown by {@linkcode Scope} for text RFC 6749 section 3.3 does not allow: an
 * empty token (a leading, trailing or doubled space) or a character outside
 * NQCHAR.
 *
 * It is a plain error, not an OAuth error: the library turns it into
 * `invalid_scope` where it parses a request's `scope` parameter, and a store
 * that reads back a stored scope which does not parse lets it propagate, so
 * the caller is answered `server_error` for what is corrupt data.
 *
 * @example
 * ```ts
 * import { Scope, ScopeSyntaxError } from "@udibo/oauth2/server";
 *
 * try {
 *   new Scope("read  write");
 * } catch (error) {
 *   console.log(error instanceof ScopeSyntaxError); // true
 * }
 * ```
 */
export class ScopeSyntaxError extends SyntaxError {
  /** Creates the error with the fixed message `invalid scope`. */
  constructor() {
    super("invalid scope");
    this.name = "ScopeSyntaxError";
  }
}

/**
 * An OAuth 2.0 scope: an immutable, ordered set of RFC 6749 scope tokens.
 *
 * Parse it once from the space-delimited string, check it as a set, and turn
 * it back into a string only for JSON or a form field. Tokens compare exactly
 * and case-sensitively; parsing drops duplicates and keeps first-seen order;
 * {@linkcode Scope.equals} ignores order. No method changes a scope: the set
 * operations return a new one.
 *
 * Narrowing (refresh, token exchange), consent reuse and device approval are
 * literal containment ({@linkcode Scope.isSupersetOf}) and nothing else. A
 * fixed vocabulary belongs in the token policy's accepted-scope decision, and
 * a hierarchy (`repo` implies `repo:read`) is expanded there at issuance, so
 * the stored scope already holds `repo repo:read`; an API can also honor a
 * hierarchy with the resource server's `scopeSatisfies` option.
 *
 * `JSON.stringify` writes the space-delimited string. Parsing sets no limit on
 * the number or length of tokens; the bound is the request or response size
 * the transport accepts.
 *
 * @example
 * ```ts
 * const granted = new Scope("read write");
 * const requested = new Scope("read");
 * granted.isSupersetOf(requested); // true
 * granted.has("write"); // true
 * granted.union(new Scope("admin")).toString(); // "read write admin"
 * granted.difference(requested).toString(); // "write"
 * ```
 */
export class Scope implements Iterable<string> {
  readonly #tokens: ReadonlySet<string>;
  #text?: string;

  /**
   * Parses a space-delimited scope string. No argument, or the empty string,
   * is the empty scope.
   *
   * @throws {ScopeSyntaxError} When a token is empty or holds a character
   * outside NQCHAR.
   */
  constructor(scope?: string) {
    if (scope === undefined || scope === "") {
      this.#tokens = new Set();
      return;
    }
    if (typeof scope !== "string" || !SCOPE.test(scope)) {
      throw new ScopeSyntaxError();
    }
    this.#tokens = new Set(scope.split(" "));
  }

  /**
   * A scope of `tokens`, each checked on its own, duplicates dropped and
   * first-seen order kept.
   *
   * @throws {ScopeSyntaxError} When a token is empty or holds a character
   * outside NQCHAR.
   *
   * @example
   * ```ts
   * Scope.fromTokens(["repo:read", "user"]).toString(); // "repo:read user"
   * ```
   */
  static fromTokens(tokens: Iterable<string>): Scope {
    const list: string[] = [];
    for (const token of tokens) {
      if (typeof token !== "string" || !SINGLE_TOKEN.test(token)) {
        throw new ScopeSyntaxError();
      }
      list.push(token);
    }
    return new Scope(list.join(" "));
  }

  /**
   * Whether the scope holds `token`, compared exactly. A string holding
   * several tokens is never held; use {@linkcode isSupersetOf} for a set.
   *
   * @throws {TypeError} If `token` is not a string, such as a `Scope`.
   */
  has(token: string): boolean {
    if (typeof token !== "string") {
      throw new TypeError("has takes one scope token as a string");
    }
    return this.#tokens.has(token);
  }

  /**
   * Whether the scope holds every token of `other` (set containment). Every
   * scope is a superset of the empty scope.
   */
  isSupersetOf(other: Scope): boolean {
    assertScope(other);
    for (const token of other) {
      if (!this.#tokens.has(token)) return false;
    }
    return true;
  }

  /** Every token of this scope, then every token of `other` it lacks. */
  union(other: Scope): Scope {
    assertScope(other);
    return Scope.fromTokens([...this, ...other]);
  }

  /** The tokens of this scope that `other` also holds, in this scope's order. */
  intersection(other: Scope): Scope {
    assertScope(other);
    return Scope.fromTokens([...this].filter((token) => other.has(token)));
  }

  /** The tokens of this scope that `other` lacks, in this scope's order. */
  difference(other: Scope): Scope {
    assertScope(other);
    return Scope.fromTokens([...this].filter((token) => !other.has(token)));
  }

  /** Whether both scopes hold the same tokens, in any order. */
  equals(other: Scope): boolean {
    assertScope(other);
    return this.size === other.size && this.isSupersetOf(other);
  }

  /** The number of tokens. */
  get size(): number {
    return this.#tokens.size;
  }

  /** Whether the scope has no tokens. */
  get isEmpty(): boolean {
    return this.#tokens.size === 0;
  }

  /** The tokens joined with single spaces, in first-seen order. */
  toString(): string {
    this.#text ??= [...this.#tokens].join(" ");
    return this.#text;
  }

  /** The space-delimited string, so `JSON.stringify` writes the wire form. */
  toJSON(): string {
    return this.toString();
  }

  /** Iterates the tokens in first-seen order. */
  [Symbol.iterator](): IterableIterator<string> {
    return this.#tokens.values();
  }
}

function assertScope(scope: unknown): asserts scope is Scope {
  if (!(scope instanceof Scope)) {
    throw new TypeError("expected a Scope; parse a string with new Scope(...)");
  }
}
