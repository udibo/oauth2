/**
 * The application's model types, named once.
 *
 * @module
 */

import type { Client } from "./client.ts";

/**
 * The application's client and user types as one object type,
 * `{ client: MyClient; user: MyUser }`. Library types that need both take it
 * as their one type parameter, and infer it from the services and grants
 * passed where they can, so an application rarely writes it. A type that
 * needs only one of them takes that one.
 *
 * @template U The constraint on the user type, `unknown` where the library
 *   does not read the user.
 *
 * @example
 * ```ts
 * import type { Client, OAuth2Types } from "@udibo/oauth2/server";
 *
 * interface AppUser {
 *   id: string;
 *   email: string;
 * }
 * type App = { client: Client; user: AppUser };
 * const types: OAuth2Types = {} as App;
 * ```
 */
export interface OAuth2Types<U = unknown> {
  /** The application's client type. */
  client: Client;
  /** The application's user type. */
  user: U;
}

/**
 * The application types of a grant built without type arguments: the
 * authorization server's grant slot decides them.
 */
// oxlint-disable-next-line typescript/no-explicit-any
export type AnyOAuth2Types = any;
