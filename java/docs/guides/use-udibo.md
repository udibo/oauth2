# Use Udibo's identity service

For Java blocks without their own build file, use the
[guide dependencies and file layout](../../README.md#compile-individual-guide-examples).

Udibo handles sign-in and issues tokens. Your Java backend completes
the callback, maintains a session and checks access to your data.

If you switch issuers, a compatible client may reuse its callback code
with new settings. [Check the new registration](adopt-with-your-current-provider.md#before-you-change-code),
including the callback URL and scopes. Test that your API checks the new
issuer and the expected audience. Plan how to map accounts and end old
sessions. Your app may need code changes if the claims or token format
differ.

You need a Udibo account to register your application;
[create one](https://www.udibo.com/create-account) if you have none. To develop without
one, use [the local identity provider](run-a-local-identity-provider.md) or
the [Java examples](../../examples/README.md).

## Spring Boot applications

Spring Security's default OAuth2 Login currently fails with Udibo. With
Spring Security 6.5.6, issuer discovery can fail at startup with
`Unknown prompt type: select_organization`. The default ID token decoder
also expects RS256. Udibo currently signs with ES256. Keep signature and
issuer verification enabled.

For browser sign-in on Spring Boot 4, use
`com.udibo:udibo-oauth2-spring-boot-starter`
with the [servlet example below](#sign-users-in). The starter brings in
the servlet module. Register the example's `UdiboSignIn::register` as a
Spring Boot `ServletContextInitializer` bean. The servlet handles login
and the callback and maintains its own session. Keep those paths out of
any competing login flow. Adding the starter alone does not configure
Spring Security's OAuth2 Login.

## What you need

Register a confidential application in your tenant's dashboard, as described
in [Connect your first application](https://www.udibo.com/docs/identity/get-started).
Gather these values for your backend.

| Value                | Use                                                                          |
| -------------------- | ---------------------------------------------------------------------------- |
| Issuer URL           | Your tenant's issuer, `https://{tenant-id}.udibo.com`; not your app's origin |
| Client ID and secret | The registration for your backend; keep the secret on the server             |
| Callback URL         | An exact registered URL, such as `https://app.example.com/auth/callback`     |
| Token validation     | Introspection or JWKS, as configured for the application                     |

For sign-in with session renewal, check **Authorization code** and
**Refresh token** under **More settings** → **Grants**. A new server app
starts with both selected. For a saved application, choose **Edit** →
**How it signs in** → **Grants**.

After saving, copy the client ID. Open **Credentials** and choose
**Create new secret**. Store the secret on the server when it appears.
You can only see it once.

Request `openid` in your sign-in request. Add `profile` or `email` if your app
needs those claims. The **Allowed scopes** field on the registration form
is for machine clients. Requesting `offline_access` alone won't enable
the **Refresh token** grant.

Use separate registrations and secrets for development and production.

## Sign users in

Mount the backend-for-frontend from [Sign users in](add-sign-in.md).
It uses `AUTH_ISSUER` to discover the tenant's endpoints. Set
`AUTH_CALLBACK_URL` to the exact URL you registered for your application.

<!-- sample: sign-in -->
```java
import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.bff.EncryptedCookieAuthRequestStorage;
import com.udibo.oauth2.bff.EncryptedCookieSessionStore;
import com.udibo.oauth2.servlet.BffServlet;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletRegistration;

public final class UdiboSignIn {
  public static void register(ServletContext context) {
    String clientId = required("AUTH_CLIENT_ID");
    Secret cookieSecret = Secret.of(required("AUTH_COOKIE_SECRET"));
    DirectClient client =
        DirectClient.builder(clientId)
            .issuer(required("AUTH_ISSUER"))
            .clientSecret(Secret.of(required("AUTH_CLIENT_SECRET")))
            .build();
    Bff bff =
        Bff.builder(
                client,
                required("AUTH_CALLBACK_URL"),
                EncryptedCookieSessionStore.builder(cookieSecret).keyContext(clientId).build(),
                EncryptedCookieAuthRequestStorage.builder(cookieSecret)
                    .keyContext(clientId)
                    .build())
            .scope(required("AUTH_SCOPES"))
            .build();
    ServletRegistration.Dynamic servlet = context.addServlet("bff", new BffServlet(bff));
    servlet.addMapping(BffServlet.urlPatterns(bff).toArray(String[]::new));
  }

  private static String required(String name) {
    String value = System.getenv(name);
    if (value == null) {
      throw new IllegalStateException("missing " + name);
    }
    return value;
  }

  private UdiboSignIn() {}
}
```

`BffServlet` serves `/auth/login`, `/auth/callback`, `/auth/logout` and
`/auth/session` in your servlet container.

## Protect your API

Check the tokens the tenant issues as in [Protect an API](protect-an-api.md):
`JwksTokenReader` with the tenant's issuer and your API's audience for JWT
access tokens, or `IntrospectionTokenReader` at the tenant's introspection
endpoint for opaque ones.

Udibo tokens can carry an organization and the user's roles and permissions
in it. `RequireConditions` (`permission`, `role`, `organization`) checks them
on a route, after the resource server accepted the token, without another
call to the tenant.

## Ask about permissions the token cannot answer

A token's claims answer for the organization it was issued in, as of when it
was issued. For anything else, such as another organization, one of your own
resources, or a decision that must be current, ask the tenant's permission
check endpoint with the caller's access token:

<!-- sample: check-permissions -->
```java
import com.udibo.oauth2.CheckPermissionsResult;
import com.udibo.oauth2.CheckResource;
import com.udibo.oauth2.PermissionChecker;
import com.udibo.oauth2.Secret;
import java.util.List;

final class Posts {
  private static final PermissionChecker CHECKER =
      PermissionChecker.builder("https://tenant-id.udibo.com/api/check").build();

  static boolean canWrite(Secret accessToken, String organizationId) throws InterruptedException {
    CheckPermissionsResult answer =
        CHECKER.check(
            accessToken,
            List.of("posts:write"),
            new CheckResource("organization", organizationId));
    return answer.allowed("posts:write");
  }

  private Posts() {}
}
```

The answer covers only the resource you name. An answer that does not match
the question, such as one about another resource or one that leaves out an
asked permission, is refused with an `UpstreamOAuth2Exception` rather than
read as a denial.

## Test the integration

`FakeTenant`, in `udibo-oauth2-testing`, answers like a tenant in-process:
discovery, sign-in, tokens, introspection, UserInfo, JWKS, the permission
check and the organization endpoints. Seed users, clients and organizations,
choose who signs in next, and run your app's tests with no network. See
[Test your integration](testing.md#test-an-app-that-signs-in-with-udibo).

Before you go live, also check by hand that:

- An expired access token is refreshed and the session continues.
- Signing out ends the session, and a revoked session cannot be restored by a
  refresh already in flight.
- A user without a permission gets `403` from the routes that need it.
