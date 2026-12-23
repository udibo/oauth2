package com.udibo.oauth2.testing.snippets;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientToken;
import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.User;
import com.udibo.oauth2.identity.PasskeyCeremony;
import com.udibo.oauth2.identity.PasskeyRegistrationOptions;
import com.udibo.oauth2.identity.PasskeyRegistrationResponse;
import com.udibo.oauth2.testing.FakeTenant;
import com.udibo.oauth2.testing.FakeTenantUser;
import com.udibo.oauth2.testing.MemoryAuthorizationServer;
import com.udibo.oauth2.testing.TestPasskeyAuthenticator;
import java.util.Set;

/** Javadoc samples for the testing artifact. */
final class TestingSnippets {
  private TestingSnippets() {}

  /** The application's client type in the samples. */
  record App(String id, Set<GrantType> grants) implements Client {}

  /** The application's user type in the samples. */
  record Person(String id) implements User {}

  static FakeTenant tenant() {
    // @start region="fake-tenant"
    FakeTenant tenant = FakeTenant.builder("https://tenant.test").build();
    tenant.addUser(FakeTenantUser.builder("user-1", "ada").build());
    tenant.signInAs("user-1");
    // @end
    return tenant;
  }

  static ClientToken memoryServer() throws Exception {
    // @start region="memory-authorization-server"
    MemoryAuthorizationServer<App, Person> oauth =
        MemoryAuthorizationServer.<App, Person>builder()
            .issuer("https://as.test")
            .client(
                new App("m2m", Set.of(GrantType.Standard.CLIENT_CREDENTIALS)), Secret.of("s"), null)
            .build();
    DirectClient client =
        DirectClient.builder("m2m")
            .issuer("https://as.test")
            .clientSecret(Secret.of("s"))
            .transport(oauth.transport())
            .build();
    ClientToken token = client.clientCredentialsToken(null);
    // @end
    return token;
  }

  static PasskeyRegistrationResponse passkey(PasskeyCeremony<PasskeyRegistrationOptions> ceremony) {
    // @start region="passkey"
    TestPasskeyAuthenticator authenticator =
        TestPasskeyAuthenticator.builder("https://login.example.com").build();
    PasskeyRegistrationResponse response = authenticator.register(ceremony.options());
    // @end
    return response;
  }
}
