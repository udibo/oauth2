package com.udibo.oauth2.testing;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * An organization in a {@link FakeTenant}.
 *
 * @param id the id {@code org_id} carries and every scoped answer is keyed by
 * @param slug the handle {@code org_slug} carries; never an authorization key
 * @param name the display name {@code /api/memberships} reports, or {@code null} for the slug
 */
public record FakeTenantOrganization(String id, String slug, @Nullable String name) {
  /** Checks the required fields. */
  public FakeTenantOrganization {
    Objects.requireNonNull(id, "id");
    Objects.requireNonNull(slug, "slug");
  }

  /**
   * An organization named by its slug.
   *
   * @param id its id
   * @param slug its slug
   * @return the organization
   */
  public static FakeTenantOrganization of(String id, String slug) {
    return new FakeTenantOrganization(id, slug, null);
  }
}
