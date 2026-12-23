package com.udibo.oauth2.testing;

import org.jspecify.annotations.Nullable;

/**
 * How the next sign-in resolves.
 *
 * @param organizationId the organization the person picks while signing in: tokens issued from that
 *     sign-in carry its {@code org_id}, {@code org_slug} and {@code org_roles}, and its permissions
 *     join theirs. {@code null} gives a person in exactly one organization that one, as on a real
 *     tenant, and a person in several none. An "organization" query parameter on the authorization
 *     request, by id or slug, overrides both for that credential, and is refused with {@code
 *     invalid_request} when the person is not a member
 * @param userAgent the browser {@code GET /api/account/sessions} reports for a new login session
 * @param ipAddress the address {@code GET /api/account/sessions} reports for a new login session
 */
public record FakeTenantSignIn(
    @Nullable String organizationId, @Nullable String userAgent, @Nullable String ipAddress) {
  /**
   * A sign-in that picks no organization and reports no device.
   *
   * @return the sign-in
   */
  public static FakeTenantSignIn none() {
    return new FakeTenantSignIn(null, null, null);
  }

  /**
   * A sign-in that picks an organization.
   *
   * @param organizationId the organization, or {@code null} for none
   * @return the sign-in
   */
  public static FakeTenantSignIn in(@Nullable String organizationId) {
    return new FakeTenantSignIn(organizationId, null, null);
  }
}
