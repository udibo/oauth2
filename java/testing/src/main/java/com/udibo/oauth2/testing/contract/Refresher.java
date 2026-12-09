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
final class Refresher<C extends Client, U extends User> {
  final List<TokenReuseEvent<C, U>> reuseEvents = Collections.synchronizedList(new ArrayList<>());
  final List<String> issued = Collections.synchronizedList(new ArrayList<>());
  private final RefreshTokenGrant<C, U> grant;
  private final RefreshTokenGrantServices<C, U> services;
  private final C client;

  Refresher(RefreshTokenStore<C, U> store, Clock clock, C client) {
    this.client = client;
    this.grant =
        RefreshTokenGrant.<C, U>builder().clock(clock).onTokenReuse(reuseEvents::add).build();
    TokenGenerator<C, U> opaque = TokenGenerator.opaque();
    TokenGenerator<C, U> generator =
        new TokenGenerator<>() {
          @Override
          public Secret generateAccessToken(AccessTokenRequest<C, U> request) throws Exception {
            return opaque.generateAccessToken(request);
          }

          @Override
          public Secret generateRefreshToken(RefreshTokenRequest<C, U> request) throws Exception {
            Secret value = opaque.generateRefreshToken(request);
            issued.add(value.expose());
            return value;
          }
        };
    this.services =
        RefreshTokenGrantServices.of(
            new ClientService<>() {
              @Override
              public @Nullable C get(String id) {
                return null;
              }

              @Override
              public @Nullable C getAuthenticated(String id, @Nullable String secret) {
                return null;
              }

              @Override
              public @Nullable U getUser(C c) {
                return null;
              }
            },
            store,
            DefaultTokenPolicy.<C, U>builder().clock(clock).build(),
            generator);
  }

  /** Refreshes {@code refreshToken} as the fixture's public client. */
  IssuedToken<C, U> refresh(String refreshToken) throws Exception {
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
}
