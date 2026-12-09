package com.udibo.oauth2.testing;

import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.Pkce;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.testing.contract.TenantContract;
import com.udibo.oauth2.testing.contract.TenantContractClient;
import com.udibo.oauth2.testing.contract.TenantContractFixture;
import com.udibo.oauth2.testing.contract.TenantContractMachineClientOptions;
import com.udibo.oauth2.testing.contract.TenantContractProfile;
import com.udibo.oauth2.testing.contract.TenantContractSignInOptions;
import com.udibo.oauth2.testing.contract.TenantContractSubjectType;
import com.udibo.oauth2.testing.contract.TenantContractTokens;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;

/** FakeTenant satisfies the Udibo Identity tenant contract. */
@DisplayName("FakeTenant satisfies the Udibo Identity tenant contract")
class FakeTenantContractTest implements TenantContract {
  private static final TenantContractClient CLIENT =
      new TenantContractClient("contract-app", Secret.of("contract-secret"));
  private static final String REDIRECT = "https://app.test/callback";

  @Override
  public TenantContractFixture tenantFixture() {
    FakeTenant tenant = FakeTenant.builder("https://tenant.test").build();
    tenant.addClient(
        FakeTenantClient.builder(CLIENT.id())
            .secret(Objects.requireNonNull(CLIENT.secret()))
            .redirectUris(REDIRECT)
            .build());
    return new Fixture(tenant);
  }

  /** Seeds one FakeTenant, signing people in through its own authorization endpoint. */
  static final class Fixture implements TenantContractFixture {
    private final FakeTenant tenant;
    private @Nullable String signedIn;
    private @Nullable String browserCookie;

    Fixture(FakeTenant tenant) {
      this.tenant = tenant;
    }

    @Override
    public String issuer() {
      return tenant.issuer();
    }

    @Override
    public TenantContractClient client() {
      return CLIENT;
    }

    @Override
    public HttpTransport transport() {
      return tenant.transport();
    }

    @Override
    public String addUser(List<String> permissions, TenantContractProfile profile) {
      String id = UUID.randomUUID().toString();
      FakeTenantUser.Builder user =
          FakeTenantUser.builder(id, id)
              .permissions(permissions)
              .emailVerified(profile.emailVerified())
              .hasPassword(profile.password());
      String email = profile.email();
      if (email != null) {
        user.email(email);
      }
      tenant.addUser(user.build());
      return id;
    }

    @Override
    public String linkAccount(String userId, String provider, @Nullable String email) {
      return tenant.linkAccount(userId, new FakeTenantLinkedAccount(provider, null, email));
    }

    @Override
    public String addOrganization() {
      String id = UUID.randomUUID().toString();
      tenant.addOrganization(FakeTenantOrganization.of(id, "org-" + id));
      return id;
    }

    @Override
    public void addMember(String organizationId, String userId, List<String> permissions) {
      tenant.addMember(
          organizationId, userId, new FakeTenantMembership(List.of("member"), permissions));
    }

    @Override
    public void removeMember(String organizationId, String userId) {
      tenant.removeMember(organizationId, userId);
    }

    @Override
    public String addRole(List<String> permissions) {
      return tenant.defineOrganizationRole(
          FakeTenantOrganizationRole.of("contract-" + UUID.randomUUID())
              .withPermissions(permissions));
    }

    @Override
    public boolean deregistersPermissions() {
      return true;
    }

    @Override
    public void deregisterPermission(String key) {
      tenant.deregisterPermission(key);
    }

    @Override
    public void grant(
        String resourceType,
        String resourceId,
        TenantContractSubjectType subjectType,
        String subjectId,
        List<String> permissions) {
      tenant.registerResourceType(resourceType);
      FakeTenantSubject subject =
          subjectType == TenantContractSubjectType.USER
              ? FakeTenantSubject.user(subjectId)
              : FakeTenantSubject.organization(subjectId);
      tenant.grant(FakeTenantGrant.of(resourceType, resourceId, subject, permissions));
    }

    @Override
    public TenantContractClient addMachineClient(TenantContractMachineClientOptions options) {
      String id = "contract-machine-" + UUID.randomUUID().toString().substring(0, 8);
      Secret secret = options.confidential() ? Secret.of(UUID.randomUUID().toString()) : null;
      FakeTenantClient.Builder client =
          FakeTenantClient.builder(id)
              .grants(GrantType.Standard.CLIENT_CREDENTIALS)
              .scopes(options.scopes())
              .machinePermissions(
                  options.permissions().stream()
                      .map(permission ->
                          switch (permission) {
                            case RESOURCE_GRANTS_READ ->
                                FakeTenantMachinePermission.RESOURCE_GRANTS_READ;
                          })
                      .toArray(FakeTenantMachinePermission[]::new));
      if (secret != null) {
        client.secret(secret);
      }
      tenant.addClient(client.build());
      return new TenantContractClient(id, secret);
    }

    @Override
    public TenantContractTokens signIn(
        String userId, @Nullable String organizationId, TenantContractSignInOptions options)
        throws Exception {
      if (!options.sameBrowser()) {
        tenant.signInAs(userId, FakeTenantSignIn.in(organizationId));
        signedIn = userId;
        browserCookie = null;
      } else if (!userId.equals(signedIn)) {
        throw new IllegalStateException("sameBrowser continues only the latest sign-in");
      }
      Secret verifier = Pkce.generateCodeVerifier();
      Map<String, String> query = new LinkedHashMap<>();
      query.put("response_type", "code");
      query.put("client_id", CLIENT.id());
      query.put("redirect_uri", REDIRECT);
      query.put("scope", "openid offline_access");
      query.put("state", "contract");
      query.put("code_challenge", Pkce.codeChallenge(verifier));
      query.put("code_challenge_method", "S256");
      if (options.sameBrowser() && organizationId != null) {
        query.put("organization", organizationId);
      }
      HttpRequest.Builder authorize =
          HttpRequest.builder(
              "GET",
              URI.create(tenant.issuer() + "/api/oauth2/authorize?" + FakeTenantTest.form(query)));
      String cookie = browserCookie;
      if (cookie != null) {
        authorize.header("Cookie", cookie);
      }
      HttpResponse redirect = tenant.handle(authorize.build());
      redirect
          .headers()
          .first("Set-Cookie")
          .ifPresent(value -> browserCookie = value.split(";", -1)[0]);
      String code =
          Objects.requireNonNull(
              FakeTenantTest.codeOf(redirect),
              () -> "authorize answered " + redirect.status() + " without a code");
      HttpResponse token =
          tenant.handle(
              HttpRequest.builder("POST", URI.create(tenant.issuer() + "/api/oauth2/token"))
                  .header(
                      "Authorization",
                      FakeTenantTest.basic(CLIENT.id(), Objects.requireNonNull(CLIENT.secret())))
                  .header("Content-Type", "application/x-www-form-urlencoded")
                  .body(
                      FakeTenantTest.form(
                          FakeTenantTest.params(
                              "grant_type",
                              "authorization_code",
                              "code",
                              code,
                              "redirect_uri",
                              REDIRECT,
                              "code_verifier",
                              verifier.expose())))
                  .build());
      Map<String, @Nullable Object> body = Json.parseObject(token.body());
      return new TenantContractTokens(
          Secret.of(String.valueOf(body.get("access_token"))),
          Secret.of(String.valueOf(body.get("refresh_token"))));
    }
  }
}
