package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Secret;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * An application's credentials at the token endpoint.
 *
 * @param id the client id
 * @param secret the client secret, which a public application is never issued
 */
public record TenantContractClient(String id, @Nullable Secret secret) {
  /** Checks the id. */
  public TenantContractClient {
    Objects.requireNonNull(id, "id");
  }
}
