import { markUpstream } from "../_upstream.ts";
import { isOAuth2Error } from "../errors.ts";

const marked = new WeakMap<Promise<unknown>, Promise<unknown>>();

function markRejection(promise: Promise<unknown>): Promise<unknown> {
  let result = marked.get(promise);
  if (!result) {
    result = promise.catch(markThrown);
    marked.set(promise, result);
  }
  return result;
}

function markThrown(error: unknown): never {
  if (isOAuth2Error(error)) markUpstream(error);
  throw error;
}

/**
 * Marks every OAuth2 error that escapes a public method of a client class as
 * upstream (PORTING.md rule 8), so a server boundary never answers with it.
 * A method that hands out one shared promise (a single-flight refresh) keeps
 * handing out one shared promise.
 */
export function markClientErrors(Class: { prototype: object }): void {
  const prototype = Class.prototype;
  for (const name of Object.getOwnPropertyNames(prototype)) {
    if (name === "constructor") continue;
    const descriptor = Object.getOwnPropertyDescriptor(prototype, name);
    const method = descriptor?.value;
    if (typeof method !== "function") continue;
    Object.defineProperty(prototype, name, {
      ...descriptor,
      value: {
        [name](this: unknown, ...args: unknown[]): unknown {
          let result: unknown;
          try {
            result = method.apply(this, args);
          } catch (error) {
            markThrown(error);
          }
          return result instanceof Promise ? markRejection(result) : result;
        },
      }[name],
    });
  }
}
