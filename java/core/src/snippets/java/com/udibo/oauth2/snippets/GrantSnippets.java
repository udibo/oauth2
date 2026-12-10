package com.udibo.oauth2.snippets;

import com.udibo.oauth2.AuthorizationCodeGrant;
import com.udibo.oauth2.ClientCredentialsGrant;
import com.udibo.oauth2.DeviceAuthorizationGrant;
import com.udibo.oauth2.PasswordGrant;
import com.udibo.oauth2.RefreshTokenGrant;
import com.udibo.oauth2.TokenExchangeGrant;
import java.time.Duration;
import java.util.List;

/** Javadoc samples for the grants. */
final class GrantSnippets {
  private GrantSnippets() {}

  static List<Object> grants() {
    // @start region="authorization-code"
    AuthorizationCodeGrant<App, Person> grant =
        AuthorizationCodeGrant.<App, Person>builder().build();
    // @end
    // @start region="client-credentials"
    ClientCredentialsGrant<App, Person> machine =
        ClientCredentialsGrant.<App, Person>builder().build();
    // @end
    // @start region="device"
    DeviceAuthorizationGrant<App, Person> device =
        DeviceAuthorizationGrant.<App, Person>builder().build();
    // @end
    // @start region="password"
    PasswordGrant<App, Person> password = PasswordGrant.<App, Person>builder().build();
    // @end
    // @start region="refresh"
    RefreshTokenGrant<App, Person> refresh =
        RefreshTokenGrant.<App, Person>builder().replayGrace(Duration.ofSeconds(10)).build();
    // @end
    // @start region="token-exchange"
    TokenExchangeGrant<App, Person> exchange =
        TokenExchangeGrant.<App, Person>builder().maxActorDepth(3).build();
    // @end
    return List.of(grant, machine, device, password, refresh, exchange);
  }
}
