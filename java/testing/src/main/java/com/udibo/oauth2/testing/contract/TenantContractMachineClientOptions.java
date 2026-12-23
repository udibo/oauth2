package com.udibo.oauth2.testing.contract;

import java.util.List;

/**
 * What {@link TenantContractFixture#addMachineClient} registers.
 *
 * @param scopes the scopes the application's tokens may carry; the suite names {@code
 *     identity:organizations:read} alone, and expects a token asking for any other to be refused
 * @param permissions the permissions an administrator assigned the application
 * @param confidential whether the application authenticates with a secret. With {@code false} it is
 *     public and issued no secret, and the suite expects the token endpoint to refuse it the grant
 *     as {@code invalid_client}. A tenant that refuses to register a public application allowed the
 *     grant may leave the grant off, since that refusal is client authentication's and comes before
 *     the grant is considered
 */
public record TenantContractMachineClientOptions(
    List<String> scopes, List<TenantContractMachinePermission> permissions, boolean confidential) {
  /** Copies the lists. */
  public TenantContractMachineClientOptions {
    scopes = List.copyOf(scopes);
    permissions = List.copyOf(permissions);
  }
}
