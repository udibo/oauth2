/**
 * The user a token is issued for: the minimum surface the framework reads.
 *
 * Extend it with your application's fields. Its `id` is the `sub` that every
 * access token, ID token, UserInfo response and introspection response
 * states, so it must be a stable, unique, non-empty string that is never
 * reassigned to another user.
 *
 * @example
 * ```ts
 * interface AppUser extends UserInterface {
 *   email: string;
 *   name: string;
 * }
 * ```
 */
export interface UserInterface {
  /** Stable, unique, non-empty user identifier, stated as the `sub` claim. */
  id: string;
}
