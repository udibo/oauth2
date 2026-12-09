package com.udibo.oauth2;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * The authorization a verified credential carries, as one checkable object: {@code scope} for what
 * the client was delegated, {@code permissions} and {@code roles} for what the person holds, and
 * the active organization. A machine token yields no roles, permissions or organization, so only
 * its scope answers. Predicates never throw; enforcement belongs to {@link ResourceServer}.
 *
 * @param scope the scope granted to the client, or {@code null} when unknown
 * @param roles the issuer-wide roles the subject holds, unmodifiable
 * @param permissions the permissions the subject holds in the credential's scope of issue,
 *     unmodifiable
 * @param organization the active organization, or {@code null} when the credential names none
 */
public record Authorization(
    @Nullable Scope scope,
    Set<String> roles,
    Set<String> permissions,
    @Nullable OrganizationContext organization) {
  /** Copies the sets. */
  public Authorization {
    roles = Collections.unmodifiableSet(new LinkedHashSet<>(roles));
    permissions = Collections.unmodifiableSet(new LinkedHashSet<>(permissions));
  }

  /**
   * Reads a verified credential's claims: {@code roles}, {@code permissions}, {@code org_id},
   * {@code org_slug} and {@code org_roles}. Malformed claims count as absent, since claim shapes
   * vary by issuer, and there is an active organization only when {@code org_id} is a string. The
   * claims must already be verified: this method trusts them.
   *
   * @param claims the verified claims, or {@code null}
   * @param scope the credential's granted scope, or {@code null} (an ID token carries none)
   * @return the authorization
   */
  public static Authorization fromClaims(
      @Nullable Map<String, ? extends @Nullable Object> claims, @Nullable Scope scope) {
    Map<String, ? extends @Nullable Object> c = claims == null ? Map.of() : claims;
    OrganizationContext organization = null;
    if (c.get("org_id") instanceof String id) {
      String slug = c.get("org_slug") instanceof String s ? s : null;
      organization = new OrganizationContext(id, slug, strings(c.get("org_roles")));
    }
    return new Authorization(
        scope, strings(c.get("roles")), strings(c.get("permissions")), organization);
  }

  /**
   * The authorization a verified token carries, from its claims and scope.
   *
   * @param token the token
   * @return the authorization
   */
  public static Authorization of(Token<?, ?> token) {
    return fromClaims(token.claims(), token.scope());
  }

  private static Set<String> strings(@Nullable Object value) {
    Set<String> result = new LinkedHashSet<>();
    if (value instanceof List<?> entries) {
      for (Object entry : entries) {
        if (entry instanceof String s) {
          result.add(s);
        }
      }
    }
    return result;
  }

  /**
   * Whether the client was granted every token of {@code scope}: the delegation check, distinct
   * from what the person may do. {@code false} when the granted scope is unknown.
   *
   * @param scope the scope
   * @return whether it was granted
   */
  public boolean hasScope(Scope scope) {
    Scope granted = this.scope;
    return granted != null && granted.containsAll(scope);
  }

  /**
   * Whether the subject holds {@code permission}: the recommended check, since a permission is the
   * contract and role names are presentation.
   *
   * @param permission the permission
   * @return whether it is held
   */
  public boolean can(String permission) {
    return permissions.contains(permission);
  }

  /**
   * Whether the subject holds the issuer-wide role {@code role}.
   *
   * @param role the role
   * @return whether it is held
   */
  public boolean hasRole(String role) {
    return roles.contains(role);
  }

  /**
   * Whether the subject holds {@code role} in the active organization.
   *
   * @param role the role
   * @return whether it is held
   */
  public boolean hasOrgRole(String role) {
    OrganizationContext org = organization;
    return org != null && org.roles().contains(role);
  }

  /**
   * Whether the credential was issued in an active organization.
   *
   * @return whether it names one
   */
  public boolean inOrganization() {
    return organization != null;
  }

  /**
   * Whether the credential was issued in the organization {@code match} names. An id never matches
   * a slug.
   *
   * @param match the organization
   * @return whether it is the active one
   */
  public boolean inOrganization(OrganizationMatch match) {
    OrganizationContext org = organization;
    if (org == null) {
      return false;
    }
    return switch (match) {
      case OrganizationMatch.Id id -> org.id().equals(id.id());
      case OrganizationMatch.Slug slug -> slug.slug().equals(org.slug());
    };
  }

  /**
   * The first non-scope condition this authorization does not meet, checked in order: organization,
   * role, organization role, permission. Scope is left to the resource server so its RFC 6750
   * challenge stays intact.
   *
   * @param conditions the conditions
   * @return the failure, or {@code null} when every condition holds
   */
  public @Nullable AuthorizationFailure unmet(RequireConditions conditions) {
    OrganizationRequirement requirement = conditions.organization();
    if (requirement != null && !meets(requirement)) {
      return new AuthorizationFailure.Organization(requirement);
    }
    for (String role : conditions.roles()) {
      if (!hasRole(role)) {
        return new AuthorizationFailure.Missing(AuthorizationFailure.Kind.ROLE, role);
      }
    }
    for (String role : conditions.orgRoles()) {
      if (!hasOrgRole(role)) {
        return new AuthorizationFailure.Missing(AuthorizationFailure.Kind.ORG_ROLE, role);
      }
    }
    for (String permission : conditions.permissions()) {
      if (!can(permission)) {
        return new AuthorizationFailure.Missing(AuthorizationFailure.Kind.PERMISSION, permission);
      }
    }
    return null;
  }

  private boolean meets(OrganizationRequirement requirement) {
    return switch (requirement) {
      case OrganizationRequirement.Any any -> inOrganization();
      case OrganizationRequirement.Is is -> inOrganization(is.organization());
    };
  }
}
