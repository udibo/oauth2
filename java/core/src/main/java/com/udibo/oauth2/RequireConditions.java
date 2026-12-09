package com.udibo.oauth2;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * Conditions a request must meet, for {@link Authorization#unmet} and {@link
 * ResourceServer#authenticate(com.udibo.oauth2.http.HttpRequest, RequireConditions)}. Every named
 * condition must hold, and a list means all of its entries; branch on the {@link Authorization} in
 * the handler for any-of checks, where the semantics stay visible.
 *
 * @param scope the scope the client must have been granted, or {@code null} for the resource
 *     server's own required scope
 * @param permissions the permissions the subject must hold, unmodifiable
 * @param roles the issuer-wide roles the subject must hold, unmodifiable
 * @param orgRoles the roles the subject must hold in the active organization, unmodifiable
 * @param organization the organization the credential must be issued in, or {@code null}
 */
public record RequireConditions(
    @Nullable Scope scope,
    List<String> permissions,
    List<String> roles,
    List<String> orgRoles,
    @Nullable OrganizationRequirement organization) {
  /**
   * Copies the lists and checks them.
   *
   * @throws IllegalArgumentException when a list holds an empty entry
   */
  public RequireConditions {
    permissions = copy(permissions);
    roles = copy(roles);
    orgRoles = copy(orgRoles);
  }

  /**
   * A builder with no conditions.
   *
   * @return the builder
   */
  public static Builder builder() {
    return new Builder();
  }

  private static List<String> copy(List<String> entries) {
    List<String> copied = List.copyOf(entries);
    if (copied.contains("")) {
      throw new IllegalArgumentException("a required role or permission is empty");
    }
    return copied;
  }

  /** Builds {@link RequireConditions}. */
  public static final class Builder {
    private @Nullable Scope scope;
    private final List<String> permissions = new ArrayList<>();
    private final List<String> roles = new ArrayList<>();
    private final List<String> orgRoles = new ArrayList<>();
    private @Nullable OrganizationRequirement organization;

    private Builder() {}

    /**
     * Requires the client to have been granted {@code scope}.
     *
     * @param scope the scope
     * @return this builder
     */
    public Builder scope(Scope scope) {
      this.scope = scope;
      return this;
    }

    /**
     * Requires the subject to hold every one of {@code permissions}.
     *
     * @param permissions the permissions
     * @return this builder
     */
    public Builder permission(String... permissions) {
      Collections.addAll(this.permissions, permissions);
      return this;
    }

    /**
     * Requires the subject to hold every one of the issuer-wide {@code roles}.
     *
     * @param roles the roles
     * @return this builder
     */
    public Builder role(String... roles) {
      Collections.addAll(this.roles, roles);
      return this;
    }

    /**
     * Requires the subject to hold every one of {@code roles} in the active organization.
     *
     * @param roles the roles
     * @return this builder
     */
    public Builder orgRole(String... roles) {
      Collections.addAll(this.orgRoles, roles);
      return this;
    }

    /**
     * Requires the credential to be issued in an organization.
     *
     * @param organization the requirement
     * @return this builder
     */
    public Builder organization(OrganizationRequirement organization) {
      this.organization = organization;
      return this;
    }

    /**
     * Builds the conditions.
     *
     * @return the conditions
     * @throws IllegalArgumentException when a role or permission is empty
     */
    public RequireConditions build() {
      return new RequireConditions(scope, permissions, roles, orgRoles, organization);
    }
  }
}
