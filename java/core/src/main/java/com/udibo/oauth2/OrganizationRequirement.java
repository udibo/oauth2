package com.udibo.oauth2;

/** The organization condition of {@link RequireConditions}: any active organization, or one. */
public sealed interface OrganizationRequirement {
  /**
   * Requires an active organization, whichever it is.
   *
   * @return the requirement
   */
  static OrganizationRequirement any() {
    return new Any();
  }

  /**
   * Requires the organization {@code match} names.
   *
   * @param match the organization
   * @return the requirement
   */
  static OrganizationRequirement is(OrganizationMatch match) {
    return new Is(match);
  }

  /** Any active organization. */
  record Any() implements OrganizationRequirement {}

  /**
   * One named organization.
   *
   * @param organization the organization
   */
  record Is(OrganizationMatch organization) implements OrganizationRequirement {}
}
