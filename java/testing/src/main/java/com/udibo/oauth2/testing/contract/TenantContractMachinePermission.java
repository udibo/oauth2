package com.udibo.oauth2.testing.contract;

/**
 * A management permission a tenant administrator assigns a machine application. The suite assigns
 * {@code resource_grants.read}, which is what {@code GET /api/resource-grants} requires.
 */
public enum TenantContractMachinePermission {
  /** Reads {@code GET /api/resource-grants}. */
  RESOURCE_GRANTS_READ("resource_grants.read");

  private final String value;

  TenantContractMachinePermission(String value) {
    this.value = value;
  }

  /**
   * The permission's wire name.
   *
   * @return the name
   */
  public String value() {
    return value;
  }
}
