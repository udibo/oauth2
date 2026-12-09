package com.udibo.oauth2.testing.contract;

/** Who a grant seeded through {@link TenantContractFixture#grant} is for. */
public enum TenantContractSubjectType {
  /** One person. */
  USER("user"),
  /** Every member of an organization. */
  ORGANIZATION("organization");

  private final String value;

  TenantContractSubjectType(String value) {
    this.value = value;
  }

  /**
   * The subject type's wire name.
   *
   * @return {@code user} or {@code organization}
   */
  public String value() {
    return value;
  }
}
