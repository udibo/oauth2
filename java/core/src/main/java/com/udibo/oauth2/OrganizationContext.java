package com.udibo.oauth2;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * The active organization a credential was issued in: the one organization whose roles and
 * permissions it carries. Anything about another organization is answered by a check endpoint
 * ({@link PermissionChecker}), never by the token.
 *
 * @param id the organization's id (the {@code org_id} claim)
 * @param slug the organization's handle (the {@code org_slug} claim), or {@code null}; a slug can
 *     be renamed or reused, so store the id
 * @param roles the roles the subject holds in this organization (the {@code org_roles} claim),
 *     unmodifiable
 */
public record OrganizationContext(String id, @Nullable String slug, Set<String> roles) {
  /** Copies {@code roles}. */
  public OrganizationContext {
    roles = Collections.unmodifiableSet(new LinkedHashSet<>(roles));
  }
}
