package com.udibo.oauth2.testing;

import java.util.List;

/**
 * A person's place in one organization.
 *
 * @param roles the roles the membership holds, as {@code org_roles}, {@code /api/memberships} and
 *     the organization API report them. {@code owner}, {@code admin} and {@code member} are the
 *     built-in tiers: {@code owner} and {@code admin} may manage the organization through its API,
 *     and only {@code owner} may delete it or deal in the {@code owner} tier. Empty is read as
 *     {@code [member]}, because a membership on a real tenant always holds a role
 * @param permissions permissions held inside this organization only, apart from any application
 *     role a manager grants the person there; they end with the membership
 */
public record FakeTenantMembership(List<String> roles, List<String> permissions) {
  /** Copies the lists. */
  public FakeTenantMembership {
    roles = List.copyOf(roles);
    permissions = List.copyOf(permissions);
  }

  /**
   * A {@code member} holding no permissions of its own.
   *
   * @return the membership
   */
  public static FakeTenantMembership member() {
    return new FakeTenantMembership(List.of(), List.of());
  }
}
