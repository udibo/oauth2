package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.http.HttpTransport;
import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * A tenant under test, and how {@link TenantContract} seeds it. The suite asks for one per test and
 * calls {@link #cleanup()} when the test ends; ids it seeds are random, so the fixtures of
 * different tests may share one tenant.
 */
public interface TenantContractFixture {
  /**
   * The tenant's origin; its RFC 8414 metadata is served beneath it.
   *
   * @return the issuer
   */
  String issuer();

  /**
   * A confidential first-party client the suite signs in with, introspects with, refreshes with and
   * revokes with. It must be allowed the {@code refresh_token} grant.
   *
   * @return the client, with its secret
   */
  TenantContractClient client();

  /**
   * How the suite reaches the tenant. The library starts no threads, so there is no default: pass
   * {@code FakeTenant.transport()}, or a transport over the network.
   *
   * @return the transport
   */
  HttpTransport transport();

  /**
   * Adds a person holding {@code permissions} tenant-wide, and returns their id. The organization
   * and account checks name a profile; the others pass {@link TenantContractProfile#defaults()}.
   *
   * @param permissions the tenant-wide permissions
   * @param profile who the person is
   * @return the person's id
   * @throws Exception when the tenant cannot be seeded
   */
  String addUser(List<String> permissions, TenantContractProfile profile) throws Exception;

  /**
   * Links an external sign-in account to a person and returns the linked account's id.
   *
   * @param userId the person
   * @param provider the provider, such as {@code github}
   * @param email the address the provider reported, or {@code null}
   * @return the linked account's id
   * @throws Exception when the tenant cannot be seeded
   */
  String linkAccount(String userId, String provider, @Nullable String email) throws Exception;

  /**
   * Adds an organization and returns its id.
   *
   * @return the organization's id
   * @throws Exception when the tenant cannot be seeded
   */
  String addOrganization() throws Exception;

  /**
   * Makes a person a {@code member} of an organization, holding {@code permissions} inside it.
   *
   * @param organizationId the organization
   * @param userId the person
   * @param permissions the permissions the membership confers
   * @throws Exception when the tenant cannot be seeded
   */
  void addMember(String organizationId, String userId, List<String> permissions) throws Exception;

  /**
   * Ends a membership.
   *
   * @param organizationId the organization
   * @param userId the person
   * @throws Exception when the tenant cannot be changed
   */
  void removeMember(String organizationId, String userId) throws Exception;

  /**
   * Defines a tenant-wide role carrying {@code permissions}, which an organization's manager may
   * grant a member through {@code POST /api/organizations/:organizationId/members/:userId/roles},
   * and returns its id.
   *
   * @param permissions the permissions the role carries
   * @return the role's id
   * @throws Exception when the tenant cannot be seeded
   */
  String addRole(List<String> permissions) throws Exception;

  /**
   * Whether {@link #deregisterPermission} works. Without it, the checks that need it are skipped.
   *
   * @return {@code false} unless overridden
   */
  default boolean deregistersPermissions() {
    return false;
  }

  /**
   * Removes a permission key from the tenant's registry, as an administrator deleting it does:
   * every role keeps carrying the key, but no role confers it or is listed for it any more. The
   * suite deregisters only keys it named for this purpose, and only when {@link
   * #deregistersPermissions()} says it may.
   *
   * @param key the permission key
   * @throws Exception when the tenant cannot be changed
   */
  default void deregisterPermission(String key) throws Exception {
    throw new UnsupportedOperationException("the fixture cannot deregister a permission key");
  }

  /**
   * Grants {@code permissions} on one instance of a resource type to a person, or to every member
   * of an organization. Registers the type if it is new.
   *
   * @param resourceType the resource type
   * @param resourceId the resource instance
   * @param subjectType who the grant is for
   * @param subjectId the person's or organization's id
   * @param permissions what the grant confers
   * @throws Exception when the tenant cannot be seeded
   */
  void grant(
      String resourceType,
      String resourceId,
      TenantContractSubjectType subjectType,
      String subjectId,
      List<String> permissions)
      throws Exception;

  /**
   * Signs the person in through the authorization-code flow and returns the tokens it issued. With
   * an organization named, the credential is issued in it; with none, the sign-in picks nothing,
   * leaving the tenant to decide. Each sign-in comes from a new browser and so starts a login
   * session of its own, unless {@code options} says otherwise.
   *
   * @param userId the person
   * @param organizationId the organization, or {@code null}
   * @param options how to sign in
   * @return the tokens
   * @throws Exception when the sign-in fails
   */
  TenantContractTokens signIn(
      String userId, @Nullable String organizationId, TenantContractSignInOptions options)
      throws Exception;

  /**
   * Registers an application allowed the {@code client_credentials} grant and no other, whose
   * tokens may carry {@code options.scopes()} and nothing else, and which a tenant administrator
   * has assigned {@code options.permissions()}. Returns the credentials it signs in with: its id,
   * and its secret when it has one.
   *
   * @param options what to register
   * @return the application's credentials
   * @throws Exception when the tenant cannot be seeded
   */
  TenantContractClient addMachineClient(TenantContractMachineClientOptions options)
      throws Exception;

  /**
   * Releases anything the fixture allocated. Called once when its test ends.
   *
   * @throws Exception when releasing fails
   */
  default void cleanup() throws Exception {}
}
