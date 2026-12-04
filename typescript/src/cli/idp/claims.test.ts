import { describe, expect, it } from "vitest";
import { BasicScope } from "../../models/scope.ts";

import { claimsForScope, claimsSupportedBy } from "./claims.ts";

const seeded = {
  preferred_username: "alice@example.com",
  name: "Alice Example",
  picture: "https://example.com/alice.png",
  email: "alice@example.com",
  email_verified: true,
  address: { country: "US" },
  phone_number: "+1 555 0100",
  phone_number_verified: false,
  roles: ["admin"],
};

describe("claimsForScope", () => {
  it.each([
    ["openid", ["roles"]],
    ["openid profile", ["name", "picture", "preferred_username", "roles"]],
    ["openid email", ["email", "email_verified", "roles"]],
    ["openid address", ["address", "roles"]],
    ["openid phone", ["phone_number", "phone_number_verified", "roles"]],
    ["openid profile email address phone", Object.keys(seeded).sort()],
  ])(
    "releases for %s only the claims its scopes map to, plus non-standard ones",
    (scope, expected) => {
      expect(
        Object.keys(claimsForScope(seeded, new BasicScope(scope))).sort(),
      ).toStrictEqual(expected);
    },
  );

  it("releases only non-standard claims when there is no scope", () => {
    expect(claimsForScope(seeded, null)).toStrictEqual({ roles: ["admin"] });
    expect(claimsForScope(seeded, undefined)).toStrictEqual({
      roles: ["admin"],
    });
  });

  it("keeps each released claim's value", () => {
    expect(
      claimsForScope(seeded, new BasicScope("openid address")),
    ).toStrictEqual({ address: { country: "US" }, roles: ["admin"] });
  });
});

describe("claimsSupportedBy", () => {
  it("lists sub and every claim any seeded user carries, once each, sorted", () => {
    expect(
      claimsSupportedBy([
        { claims: { preferred_username: "a", email: "a@example.com" } },
        { claims: { preferred_username: "b", roles: [] } },
      ]),
    ).toStrictEqual(["email", "preferred_username", "roles", "sub"]);
  });
});
