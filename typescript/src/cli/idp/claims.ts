import { Scope } from "../../models/scope.ts";

const SCOPE_CLAIMS: Readonly<Record<string, readonly string[]>> = {
  profile: [
    "name",
    "family_name",
    "given_name",
    "middle_name",
    "nickname",
    "preferred_username",
    "profile",
    "picture",
    "website",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
    "updated_at",
  ],
  email: ["email", "email_verified"],
  address: ["address"],
  phone: ["phone_number", "phone_number_verified"],
};

const CLAIM_SCOPE = new Map<string, string>(
  Object.entries(SCOPE_CLAIMS).flatMap(([scope, claims]) =>
    claims.map((claim) => [claim, scope] as const),
  ),
);

/**
 * The claims a token for `scope` may carry: each standard claim only when the
 * scope OpenID Connect Core §5.4 maps it to was granted, and every
 * non-standard claim whatever the scope.
 */
export function claimsForScope(
  claims: Record<string, unknown>,
  scope: Scope | null | undefined,
): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(claims).filter(([name]) => {
      const required = CLAIM_SCOPE.get(name);
      return (
        required === undefined ||
        scope?.isSupersetOf(new Scope(required)) === true
      );
    }),
  );
}

/**
 * The `claims_supported` list for a set of seeded users: `sub` and every claim
 * any of them carries, sorted.
 */
export function claimsSupportedBy(
  users: readonly { claims: Record<string, unknown> }[],
): string[] {
  const names = new Set(["sub"]);
  for (const user of users) {
    for (const name of Object.keys(user.claims)) names.add(name);
  }
  return [...names].sort();
}
