package com.udibo.oauth2.snippets;

import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.ClientCredentialsGrant;
import com.udibo.oauth2.RefreshTokenGrant;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;

/** Javadoc samples for {@link AuthorizationServer}. */
final class AuthorizationServerSnippets {
  private AuthorizationServerSnippets() {}

  static HttpResponse serve(MyServices services, HttpRequest request) throws InterruptedException {
    // @start region="build"
    AuthorizationServer<App, Person, MyServices> server =
        AuthorizationServer.<App, Person, MyServices>builder(
                AuthorizationServerContext.builder(services)
                    .issuer("https://auth.example.com")
                    .build())
            .grant(ClientCredentialsGrant.<App, Person>builder().build())
            .grant(RefreshTokenGrant.<App, Person>builder().build())
            .build();
    HttpResponse response = server.handleTokenRequest(request);
    // @end
    return response;
  }

  static AuthorizationServerContext<MyServices> context(MyServices services) {
    // @start region="context"
    AuthorizationServerContext<MyServices> context =
        AuthorizationServerContext.builder(services).issuer("https://auth.example.com").build();
    // @end
    return context;
  }
}
