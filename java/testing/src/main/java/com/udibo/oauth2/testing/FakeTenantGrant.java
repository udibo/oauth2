package com.udibo.oauth2.testing;

import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * Permissions on one resource instance, for one subject.
 *
 * @param resourceType a type registered with {@link FakeTenant#registerResourceType}
 * @param resourceId your id for the instance
 * @param subject a user, or an organization whose every member it admits
 * @param permissions what the subject may do on that one resource
 * @param role the slug of the role the grant confers, as {@code GET /api/resource-grants} reports
 *     it: {@code roleSlug}, with the name {@link FakeTenant#defineOrganizationRole} gave it as
 *     {@code roleName}, or the slug again. {@code null} builds a slug from {@code permissions}. A
 *     built-in tier ({@code owner}, {@code admin}, {@code member}) is listed as {@code builtInRole}
 *     with no {@code roleId}. It changes only how the grant is listed; what it confers stays {@code
 *     permissions}
 */
public record FakeTenantGrant(
    String resourceType,
    String resourceId,
    FakeTenantSubject subject,
    List<String> permissions,
    @Nullable String role) {
  /** Checks the fields and copies the list. */
  public FakeTenantGrant {
    Objects.requireNonNull(resourceType, "resourceType");
    Objects.requireNonNull(resourceId, "resourceId");
    Objects.requireNonNull(subject, "subject");
    permissions = List.copyOf(permissions);
  }

  /**
   * A grant listed under a slug built from its permissions.
   *
   * @param resourceType the resource type
   * @param resourceId the resource id
   * @param subject who it is for
   * @param permissions what it confers
   * @return the grant
   */
  public static FakeTenantGrant of(
      String resourceType, String resourceId, FakeTenantSubject subject, List<String> permissions) {
    return new FakeTenantGrant(resourceType, resourceId, subject, permissions, null);
  }

  /**
   * This grant listed under another role.
   *
   * @param value the role's slug
   * @return the grant
   */
  public FakeTenantGrant withRole(String value) {
    return new FakeTenantGrant(resourceType, resourceId, subject, permissions, value);
  }
}
