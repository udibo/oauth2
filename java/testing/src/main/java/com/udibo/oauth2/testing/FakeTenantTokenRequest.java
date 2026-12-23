package com.udibo.oauth2.testing;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What {@link FakeTenant#issueAccessToken} mints a token for.
 *
 * @param clientId the registered client the token is issued to
 * @param userId the person the token is for
 * @param organizationId the organization the token answers for, or {@code null}: a person in
 *     exactly one organization then gets that one, and a person in several none
 * @param scope the granted scope, or {@code null} for {@code openid}
 */
public record FakeTenantTokenRequest(
    String clientId, String userId, @Nullable String organizationId, @Nullable String scope) {
  /** Checks the required fields. */
  public FakeTenantTokenRequest {
    Objects.requireNonNull(clientId, "clientId");
    Objects.requireNonNull(userId, "userId");
  }

  /**
   * A token with the {@code openid} scope, in the organization the tenant picks.
   *
   * @param clientId the client
   * @param userId the person
   * @return the request
   */
  public static FakeTenantTokenRequest of(String clientId, String userId) {
    return new FakeTenantTokenRequest(clientId, userId, null, null);
  }
}
