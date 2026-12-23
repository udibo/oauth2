package com.udibo.oauth2.testing.contract;

import org.jspecify.annotations.Nullable;

/**
 * Who a person added with {@link TenantContractFixture#addUser} is.
 *
 * @param email the address the person holds; {@code null} lets the fixture give them any address or
 *     none
 * @param emailVerified whether that address is verified
 * @param password whether the person has a password. With {@code false}, the fixture must still be
 *     able to sign them in, the way a tenant signs such a person in through a linked account
 */
public record TenantContractProfile(
    @Nullable String email, boolean emailVerified, boolean password) {
  /**
   * No address named, a verified address if any, and a password.
   *
   * @return the profile
   */
  public static TenantContractProfile defaults() {
    return new TenantContractProfile(null, true, true);
  }

  /**
   * A person holding a verified address and a password.
   *
   * @param email the address
   * @return the profile
   */
  public static TenantContractProfile withEmail(String email) {
    return new TenantContractProfile(email, true, true);
  }
}
