package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Secret;
import java.util.Objects;

/**
 * A token response from a completed sign-in, as {@link TenantContractFixture#signIn} returns it.
 *
 * @param accessToken the access token the sign-in issued
 * @param refreshToken the refresh token the sign-in issued
 */
public record TenantContractTokens(Secret accessToken, Secret refreshToken) {
  /** Checks the fields. */
  public TenantContractTokens {
    Objects.requireNonNull(accessToken, "accessToken");
    Objects.requireNonNull(refreshToken, "refreshToken");
  }
}
