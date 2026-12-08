package com.udibo.oauth2;

/**
 * Names one organization for {@link Authorization#inOrganization(OrganizationMatch)}. An id matches
 * only the {@code org_id} claim and a slug only the {@code org_slug} claim, so a slug that spells
 * another organization's id never passes an id check.
 */
public sealed interface OrganizationMatch {
  /**
   * Matches the organization's id.
   *
   * @param id the {@code org_id} to match
   * @return the match
   */
  static OrganizationMatch id(String id) {
    return new Id(id);
  }

  /**
   * Matches the organization's slug.
   *
   * @param slug the {@code org_slug} to match
   * @return the match
   */
  static OrganizationMatch slug(String slug) {
    return new Slug(slug);
  }

  /**
   * An id match.
   *
   * @param id the {@code org_id} to match
   */
  record Id(String id) implements OrganizationMatch {}

  /**
   * A slug match.
   *
   * @param slug the {@code org_slug} to match
   */
  record Slug(String slug) implements OrganizationMatch {}
}
