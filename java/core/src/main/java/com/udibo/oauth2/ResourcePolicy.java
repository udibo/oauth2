package com.udibo.oauth2;

import org.jspecify.annotations.Nullable;

/**
 * Decides whether one RFC 8707 resource may be bound to a token. Giving one to the authorization
 * code, client credentials or token exchange grant enables resource indicators on it.
 *
 * <p>One policy serves every grant, and the context names the one asking. Check {@code client} as
 * well as {@code user}, or a machine client whose {@code getUser} resolves a person can be bound to
 * any resource that person may use, with no interaction. The bound value is compared exactly at
 * later steps, so accept only the canonical spelling of each resource.
 *
 * <p>Enabling resource indicators requires a token store that persists {@link Token#resource()}.
 * The device authorization and password grants do not support resource indicators.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
@FunctionalInterface
public interface ResourcePolicy<TClient extends Client, TUser extends User> {
  /**
   * Answers {@code true} to bind {@code resource} (or no resource, when {@code null}) to the token;
   * {@code false} refuses with {@code invalid_target}. Called after client authentication and scope
   * acceptance, even when no resource was supplied. The URI is validated and passed unchanged.
   *
   * @param client the client
   * @param user the signed-in user at the authorization endpoint, the client's own user for client
   *     credentials, or {@code null}
   * @param resource the requested resource, or {@code null}
   * @param scope the accepted scope, or {@code null}
   * @param context the grant asking
   * @return whether to bind it
   * @throws Exception when the decision cannot be made
   */
  boolean acceptedResource(
      TClient client,
      @Nullable TUser user,
      @Nullable String resource,
      @Nullable Scope scope,
      ResourcePolicyContext context)
      throws Exception;
}
