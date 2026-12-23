package com.udibo.oauth2.testing;

/**
 * A management permission a tenant administrator assigns a machine application, apart from any
 * permission a role carries. A real tenant also knows {@code resource_grants.write}; the fake
 * answers only the read it serves.
 */
public enum FakeTenantMachinePermission {
  /** Lets the application's own token read {@code GET /api/resource-grants}. */
  RESOURCE_GRANTS_READ("resource_grants.read");

  private final String value;

  FakeTenantMachinePermission(String value) {
    this.value = value;
  }

  /**
   * The permission's wire name.
   *
   * @return the name, such as {@code resource_grants.read}
   */
  public String value() {
    return value;
  }
}
