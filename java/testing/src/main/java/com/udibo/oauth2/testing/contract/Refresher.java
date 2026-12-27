package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.AccessTokenRequest;
import com.udibo.oauth2.AuthenticatedClient;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientAuthenticationMethod;
import com.udibo.oauth2.ClientService;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.Form;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.RefreshTokenGrant;
import com.udibo.oauth2.RefreshTokenGrantServices;
import com.udibo.oauth2.RefreshTokenRequest;
import com.udibo.oauth2.RefreshTokenStore;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenRequest;
import com.udibo.oauth2.TokenRequestBinding;
import com.udibo.oauth2.TokenReuseEvent;
import com.udibo.oauth2.User;
import com.udibo.oauth2.http.HttpRequest;
import java.net.URI;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.jspecify.annotations.Nullable;

/** A refresh token grant over a store, recording reuse events and the refresh tokens it mints. */
final class Refresher<TClient extends Client, TUser extends User> {
  final List<TokenReuseEvent<TClient, TUser>> reuseEvents =
      Collections.synchronizedList(new ArrayList<>());
  final List<String> issued = Collections.synchronizedList(new ArrayList<>());
  private final RefreshTokenGrant<TClient, TUser> grant;
  private final RefreshTokenGrantServices<TClient, TUser> services;
  private final TClient client;

  Refresher(RefreshTokenStore<TClient, TUser> store, Clock clock, TClient client) {
    this.client = client;
    this.grant =
        RefreshTokenGrant.<TClient, TUser>builder()
            .clock(clock)
            .onTokenReuse(reuseEvents::add)
            .build();
    TokenGenerator<TClient, TUser> opaque = TokenGenerator.opaque();
    TokenGenerator<TClient, TUser> generator =
        new TokenGenerator<>() {
          @Override
          public Secret generateAccessToken(AccessTokenRequest<TClient, TUser> request)
              throws Exception {
            return opaque.generateAccessToken(request);
          }

          @Override
          public Secret generateRefreshToken(RefreshTokenRequest<TClient, TUser> request)
              throws Exception {
            Secret value = opaque.generateRefreshToken(request);
            issued.add(value.expose());
            return value;
          }
        };
    this.services =
        RefreshTokenGrantServices.of(
            noClients(),
            store,
            DefaultTokenPolicy.<TClient, TUser>builder().clock(clock).build(),
            generator);
  }

  /** Refreshes {@code refreshToken} as the fixture's public client. */
  IssuedToken<TClient, TUser> refresh(String refreshToken) throws Exception {
    TokenRequest request =
        TokenRequest.of(
            HttpRequest.builder("POST", URI.create("https://as.test/token")).build(),
            Form.of("grant_type", "refresh_token", "refresh_token", refreshToken));
    return grant.token(
        request,
        services,
        new AuthenticatedClient<>(client, ClientAuthenticationMethod.NONE),
        TokenRequestBinding.NONE);
  }

  static <TClient extends Client, TUser extends User> ClientService<TClient, TUser> noClients() {
    return new ClientService<>() {
      @Override
      public @Nullable TClient get(String id) {
        return null;
      }

      @Override
      public @Nullable TClient getAuthenticated(String id, @Nullable String secret) {
        return null;
      }

      @Override
      public @Nullable TUser getUser(TClient c) {
        return null;
      }
    };
  }
}
