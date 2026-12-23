package com.udibo.oauth2.testing;

import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A tenant-wide role your tenant defines beside the built-in tiers. A membership or an invitation
 * may name it by slug, and an organization's manager may grant it to a member as an application
 * role by id.
 *
 * @param slug the role a membership, an invitation or {@code org_roles} names
 * @param name how the role is named to people, or {@code null} for the slug
 * @param id the id {@code member-roles} lists and {@code POST .../members/:userId/roles} takes, or
 *     {@code null} for a new UUID, or the id the slug already has when it is defined again
 * @param permissions what the role confers inside an organization on a member it is granted to
 *     there
 */
public record FakeTenantOrganizationRole(
    String slug, @Nullable String name, @Nullable String id, List<String> permissions) {
  /** Checks the slug and copies the list. */
  public FakeTenantOrganizationRole {
    Objects.requireNonNull(slug, "slug");
    permissions = List.copyOf(permissions);
  }

  /**
   * A role conferring nothing, named by its slug.
   *
   * @param slug its slug
   * @return the role
   */
  public static FakeTenantOrganizationRole of(String slug) {
    return new FakeTenantOrganizationRole(slug, null, null, List.of());
  }

  /**
   * This role under a display name.
   *
   * @param value the name
   * @return the role
   */
  public FakeTenantOrganizationRole withName(String value) {
    return new FakeTenantOrganizationRole(slug, value, id, permissions);
  }

  /**
   * This role under a given id.
   *
   * @param value the id
   * @return the role
   */
  public FakeTenantOrganizationRole withId(String value) {
    return new FakeTenantOrganizationRole(slug, name, value, permissions);
  }

  /**
   * This role conferring permissions.
   *
   * @param value the permissions
   * @return the role
   */
  public FakeTenantOrganizationRole withPermissions(List<String> value) {
    return new FakeTenantOrganizationRole(slug, name, id, value);
  }
}
