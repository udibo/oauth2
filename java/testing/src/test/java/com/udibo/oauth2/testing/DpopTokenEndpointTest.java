package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AuthenticatedClient;
import com.udibo.oauth2.AuthorizationCode;
import com.udibo.oauth2.AuthorizationCodeGrant;
import com.udibo.oauth2.AuthorizationCodeGrantServices;
import com.udibo.oauth2.AuthorizationCodeTokenStore;
import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.AuthorizationServerEndpoint;
import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientCredentialsGrant;
import com.udibo.oauth2.CodeExchangeOutcome;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.DpopKey;
import com.udibo.oauth2.DpopVerifier;
import com.udibo.oauth2.Grant;
import com.udibo.oauth2.GrantServices;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.MemoryDpopReplayStore;
import com.udibo.oauth2.Pkce;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.RefreshTokenGrant;
import com.udibo.oauth2.RefreshTokenGrantServices;
import com.udibo.oauth2.RefreshTokenStore;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenConfirmation;
import com.udibo.oauth2.TokenExchangeGrant;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.TokenRequest;
import com.udibo.oauth2.TokenRequestBinding;
import com.udibo.oauth2.TokenStore;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.User;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class DpopTokenEndpointTest {
  record App(String id, Set<GrantType> grants, boolean dpopBoundAccessTokens) implements Client {}

  record Person(String id) implements User {}

  record Services(
      MemoryClientService<App, Person> clientService,
      RefreshTokenStore<App, Person> tokenService,
      TokenPolicy<App, Person> tokenPolicy,
      TokenGenerator<App, Person> tokenGenerator)
      implements RefreshTokenGrantServices<App, Person> {}

  private static final String ISSUER = "https://as.test";
  private static final String TOKEN_URL = ISSUER + "/token";
  private static final App SERVICE =
      new App(
          "svc",
          Set.of(GrantType.Standard.CLIENT_CREDENTIALS, GrantType.Standard.REFRESH_TOKEN),
          false);
  private static final App BOUND =
      new App("bound", Set.of(GrantType.Standard.CLIENT_CREDENTIALS), true);
  private static final App SPA =
      new App(
          "spa",
          Set.of(GrantType.Standard.AUTHORIZATION_CODE, GrantType.Standard.REFRESH_TOKEN),
          false);
  private static final App AGENT =
      new App("agent", Set.of(GrantType.Standard.TOKEN_EXCHANGE), false);
  private static final Person USER = new Person("u1");

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryUserService<Person> users = MemoryUserService.create();
  private final MemoryClientService<App, Person> clients = MemoryClientService.create(users);
  private final MemoryAuthorizationCodeService<App, Person> codes =
      MemoryAuthorizationCodeService.create(clock, Duration.ofMinutes(10));
  private final MemoryTokenStore<App, Person> store = MemoryTokenStore.create(codes, clock);
  private final Services services =
      new Services(
          clients,
          store,
          DefaultTokenPolicy.<App, Person>builder().clock(clock).build(),
          TokenGenerator.opaque());
  private final DpopVerifier verifier =
      DpopVerifier.builder()
          .clock(clock)
          .replayStore(MemoryDpopReplayStore.builder().clock(clock).build())
          .build();
  private final DpopKey key = DpopKey.generate();

  DpopTokenEndpointTest() throws Exception {
    users.register(USER, "alice", Secret.of("pw"));
    clients.register(SERVICE, Secret.of("s3cret"), null);
    clients.register(BOUND, Secret.of("s3cret"), null);
    clients.register(SPA);
    clients.register(AGENT, Secret.of("s3cret"), null);
  }

  private AuthorizationServer.Builder<App, Person, Services> builder(
      AuthorizationServerContext<Services> context) {
    return AuthorizationServer.<App, Person, Services>builder(context)
        .clock(clock)
        .grant(ClientCredentialsGrant.<App, Person>builder().build())
        .grant(RefreshTokenGrant.<App, Person>builder().clock(clock).build());
  }

  private AuthorizationServer<App, Person, Services> server() {
    return builder(AuthorizationServerContext.builder(services).issuer(ISSUER).build())
        .dpop(verifier)
        .build();
  }

  private HttpRequest post(String clientId, String body, @Nullable String proof) {
    HttpRequest.Builder b =
        HttpRequest.builder("POST", URI.create("https://internal.host/token"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body);
    if (!clientId.equals("spa")) {
      b.header("authorization", BasicAuth.encode(clientId, "s3cret"));
    }
    if (proof != null) {
      b.header("DPoP", proof);
    }
    return b.build();
  }

  private String proof(DpopKey with) {
    return with.proof("POST", TOKEN_URL, null, null, clock);
  }

  private static Map<String, @Nullable Object> json(HttpResponse response) {
    return Json.parseObject(response.body());
  }

  @Test
  void bindsTheTokensOfARequestWithAValidProofToItsKey() throws Exception {
    HttpResponse response =
        server().handleTokenRequest(post("svc", "grant_type=client_credentials", proof(key)));
    assertEquals(200, response.status(), response.bodyText());
    Map<String, @Nullable Object> body = json(response);
    assertEquals("DPoP", body.get("token_type"));
    Token<App, Person> stored = store.getToken((String) body.get("access_token"));
    assertNotNull(stored);
    assertEquals(new TokenConfirmation(key.thumbprint()), stored.confirmation());
  }

  @Test
  void leavesARequestWithoutAProofUnchanged() throws Exception {
    Map<String, @Nullable Object> body =
        json(server().handleTokenRequest(post("svc", "grant_type=client_credentials", null)));
    assertEquals("Bearer", body.get("token_type"));
    assertNull(store.getToken((String) body.get("access_token")).confirmation());
  }

  @Test
  void checksHtuAgainstTheConfiguredTokenEndpoint() throws Exception {
    String wrong = key.proof("POST", "https://internal.host/token", null, null, clock);
    HttpResponse response =
        server().handleTokenRequest(post("svc", "grant_type=client_credentials", wrong));
    assertEquals(400, response.status());
    assertEquals("invalid_dpop_proof", json(response).get("error"));
  }

  @Test
  void refusesAReplayedProofAndTwoProofs() throws Exception {
    AuthorizationServer<App, Person, Services> server = server();
    String once = proof(key);
    assertEquals(
        200,
        server.handleTokenRequest(post("svc", "grant_type=client_credentials", once)).status());
    HttpResponse replay =
        server.handleTokenRequest(post("svc", "grant_type=client_credentials", once));
    assertEquals("invalid_dpop_proof", json(replay).get("error"));
    HttpRequest two =
        post("svc", "grant_type=client_credentials", proof(key)).toBuilder()
            .header("DPoP", proof(key))
            .build();
    assertEquals("invalid_dpop_proof", json(server.handleTokenRequest(two)).get("error"));
  }

  @Test
  void ignoresADpopHeaderWithoutTheDpopOption() throws Exception {
    AuthorizationServer<App, Person, Services> plain =
        builder(AuthorizationServerContext.builder(services).issuer(ISSUER).build()).build();
    Map<String, @Nullable Object> body =
        json(plain.handleTokenRequest(post("svc", "grant_type=client_credentials", proof(key))));
    assertEquals("Bearer", body.get("token_type"));
    HttpResponse bound =
        plain.handleTokenRequest(post("bound", "grant_type=client_credentials", proof(key)));
    assertEquals(500, bound.status());
  }

  @Test
  void requiresAProofFromADpopBoundClient() throws Exception {
    HttpResponse refused =
        server().handleTokenRequest(post("bound", "grant_type=client_credentials", null));
    assertEquals(400, refused.status());
    assertEquals("invalid_dpop_proof", json(refused).get("error"));
    HttpResponse issued =
        server().handleTokenRequest(post("bound", "grant_type=client_credentials", proof(key)));
    assertEquals("DPoP", json(issued).get("token_type"));
  }

  @Test
  void refusesAndRevokesWhenTheGrantDoesNotBind() throws Exception {
    ClientCredentialsGrant<App, Person> inner =
        ClientCredentialsGrant.<App, Person>builder().build();
    Grant<App, Person, GrantServices<App, Person>> ignoring =
        new Grant<>() {
          @Override
          public String grantType() {
            return inner.grantType();
          }

          @Override
          public boolean issuesIdToken() {
            return false;
          }

          @Override
          public AuthenticatedClient<App> authenticateClient(
              TokenRequest request, GrantServices<App, Person> s) throws Exception {
            return inner.authenticateClient(request, s);
          }

          @Override
          public IssuedToken<App, Person> token(
              TokenRequest request,
              GrantServices<App, Person> s,
              AuthenticatedClient<App> client,
              TokenRequestBinding binding)
              throws Exception {
            return inner.token(request, s, client, TokenRequestBinding.NONE);
          }
        };
    AuthorizationServer<App, Person, Services> server =
        AuthorizationServer.<App, Person, Services>builder(
                AuthorizationServerContext.builder(services).issuer(ISSUER).build())
            .clock(clock)
            .grant(ignoring)
            .dpop(verifier)
            .build();
    HttpResponse refused =
        server.handleTokenRequest(post("bound", "grant_type=client_credentials", proof(key)));
    assertEquals(500, refused.status());
    HttpResponse ordinary =
        server.handleTokenRequest(post("svc", "grant_type=client_credentials", proof(key)));
    assertEquals("Bearer", json(ordinary).get("token_type"));
  }

  @Test
  void isAServerErrorWhenNoTokenEndpointResolves() throws Exception {
    AuthorizationServer<App, Person, Services> server =
        builder(AuthorizationServerContext.builder(services).build()).dpop(verifier).build();
    HttpResponse response =
        server.handleTokenRequest(post("svc", "grant_type=client_credentials", proof(key)));
    assertEquals(500, response.status());
  }

  @Test
  void replayDuringRotationReadbackIsAnInvalidGrant() throws Exception {
    Token<App, Person> token =
        Token.<App, Person>builder(Secret.of("at"), SPA)
            .user(USER)
            .scope(Scope.of("read"))
            .accessTokenExpiresAt(clock.instant().plus(Duration.ofMinutes(5)))
            .confirmation(new TokenConfirmation(key.thumbprint()))
            .build();
    store.saveRefreshToken(
        RefreshToken.of(token, Secret.of("rt")).withFamily("family", clock.instant()));
    String body = "grant_type=refresh_token&client_id=spa&refresh_token=rt";
    // Force replay between atomic rotation and reading the successor back.
    class ReplayingStore extends ForwardingTokenStore<App, Person>
        implements RefreshTokenStore<App, Person> {
      ReplayingStore() {
        super(store);
      }

      @Override
      public @Nullable RefreshToken<App, Person> rotate(
          RefreshToken<App, Person> current, RefreshToken<App, Person> next) throws Exception {
        RefreshToken<App, Person> rotated = store.rotate(current, next);
        assertNotNull(rotated);
        HttpResponse replay = server().handleTokenRequest(post("spa", body, proof(key)));
        assertEquals("invalid_grant", json(replay).get("error"));
        assertNull(store.getToken(next.token().accessToken().expose()));
        assertNull(store.getRefreshToken(next.refreshToken().expose()));
        return rotated;
      }

      @Override
      public boolean hasLiveRefreshToken(String familyId) throws Exception {
        return store.hasLiveRefreshToken(familyId);
      }

      @Override
      public boolean isWithinReplayGrace(RefreshToken<App, Person> tombstone, Duration grace)
          throws Exception {
        return store.isWithinReplayGrace(tombstone, grace);
      }
    }
    Services racing =
        new Services(
            clients, new ReplayingStore(), services.tokenPolicy(), services.tokenGenerator());
    var endpoint =
        builder(AuthorizationServerContext.builder(racing).issuer(ISSUER).build())
            .dpop(verifier)
            .build();
    HttpResponse response = endpoint.handleTokenRequest(post("spa", body, proof(key)));
    assertEquals(400, response.status(), response.bodyText());
    assertEquals("invalid_grant", json(response).get("error"));
    assertFalse(json(response).containsKey("access_token"));
    assertFalse(json(response).containsKey("refresh_token"));
  }

  @Test
  void aPartlyStoredRefreshedPairIsRevoked() throws Exception {
    for (boolean accessLost : List.of(true, false)) {
      String id = accessLost ? "unbound" : "lost";
      Token<App, Person> token =
          Token.<App, Person>builder(Secret.of("at-" + id), SPA)
              .user(USER)
              .accessTokenExpiresAt(clock.instant().plus(Duration.ofMinutes(5)))
              .confirmation(new TokenConfirmation(key.thumbprint()))
              .build();
      store.saveRefreshToken(RefreshToken.of(token, Secret.of(id)).withFamily(id, clock.instant()));
      class PartialStore extends ForwardingTokenStore<App, Person>
          implements RefreshTokenStore<App, Person> {
        private @Nullable RefreshToken<App, Person> next;

        PartialStore() {
          super(store);
        }

        @Override
        public @Nullable Token<App, Person> getToken(String accessToken) throws Exception {
          return next != null && accessLost ? null : super.getToken(accessToken);
        }

        @Override
        public @Nullable RefreshToken<App, Person> getRefreshToken(String refreshToken)
            throws Exception {
          if (next == null) {
            return super.getRefreshToken(refreshToken);
          }
          Token<App, Person> unbound =
              Token.<App, Person>builder(next.token().accessToken(), SPA).user(USER).build();
          return accessLost ? RefreshToken.of(unbound, next.refreshToken()) : null;
        }

        @Override
        public @Nullable RefreshToken<App, Person> rotate(
            RefreshToken<App, Person> current, RefreshToken<App, Person> successor)
            throws Exception {
          next = store.rotate(current, successor);
          return next;
        }

        @Override
        public boolean hasLiveRefreshToken(String familyId) throws Exception {
          return store.hasLiveRefreshToken(familyId);
        }

        @Override
        public boolean isWithinReplayGrace(RefreshToken<App, Person> tombstone, Duration grace)
            throws Exception {
          return store.isWithinReplayGrace(tombstone, grace);
        }
      }
      PartialStore partial = new PartialStore();
      Services faulty =
          new Services(clients, partial, services.tokenPolicy(), services.tokenGenerator());
      HttpResponse response =
          builder(AuthorizationServerContext.builder(faulty).issuer(ISSUER).build())
              .dpop(verifier)
              .build()
              .handleTokenRequest(
                  post(
                      "spa",
                      "grant_type=refresh_token&client_id=spa&refresh_token=" + id,
                      proof(key)));
      assertEquals(accessLost ? 500 : 400, response.status(), response.bodyText());
      assertEquals(accessLost ? "server_error" : "invalid_grant", json(response).get("error"));
      RefreshToken<App, Person> next = partial.next;
      assertNotNull(next);
      assertNull(store.getToken(next.token().accessToken().expose()));
    }
  }

  @Test
  void replayDuringCodeExchangeReadbackIsAnInvalidGrant() throws Exception {
    Secret verifier = Pkce.generateCodeVerifier();
    codes.save(
        new AuthorizationCode<>(
            Secret.of("code"),
            clock.instant().plus(Duration.ofMinutes(1)),
            SPA,
            USER,
            null,
            null,
            Pkce.codeChallenge(verifier),
            Pkce.S256,
            null,
            null,
            null,
            null,
            key.thumbprint()));
    String body =
        "grant_type=authorization_code&client_id=spa&code=code&code_verifier=" + verifier.expose();
    // Force replay between the atomic exchange and reading the token back.
    class ReplayingStore extends ForwardingTokenStore<App, Person>
        implements AuthorizationCodeTokenStore<App, Person> {
      ReplayingStore() {
        super(store);
      }

      @Override
      public CodeExchangeOutcome<App, Person> exchangeCode(
          String code, AuthorizationCode<App, Person> record, IssuedToken<App, Person> token)
          throws Exception {
        CodeExchangeOutcome<App, Person> outcome = store.exchangeCode(code, record, token);
        HttpResponse replay = codeServer(store).handleTokenRequest(post("spa", body, proof(key)));
        assertEquals("invalid_grant", json(replay).get("error"));
        assertNull(store.getToken(token.token().accessToken().expose()));
        return outcome;
      }

      @Override
      public boolean revokeCode(
          String code, @Nullable App client, @Nullable String codeVerifierHash) throws Exception {
        return store.revokeCode(code, client, codeVerifierHash);
      }
    }
    HttpResponse response =
        codeServer(new ReplayingStore()).handleTokenRequest(post("spa", body, proof(key)));
    assertEquals(400, response.status(), response.bodyText());
    assertEquals("invalid_grant", json(response).get("error"));
    assertFalse(json(response).containsKey("access_token"));
  }

  @Test
  void aSubjectRevokedBeforeTheExchangeReadbackIsAnInvalidGrant() throws Exception {
    store.save(
        Token.<App, Person>builder(Secret.of("subject"), SPA)
            .user(USER)
            .accessTokenExpiresAt(clock.instant().plus(Duration.ofMinutes(5)))
            .build());
    class RevokingStore extends ForwardingTokenStore<App, Person> {
      private int exchangedReads;

      RevokingStore() {
        super(store);
      }

      @Override
      public @Nullable Token<App, Person> getToken(String accessToken) throws Exception {
        Token<App, Person> token = store.getToken(accessToken);
        // The grant reads the new token first; the DPoP check is the second read.
        if (token != null && token.exchangedFrom() != null && ++exchangedReads == 2) {
          store.revoke("subject", TokenTypeHint.ACCESS_TOKEN);
        }
        return store.getToken(accessToken);
      }
    }
    RevokingStore revoking = new RevokingStore();
    HttpResponse response =
        grantServer(revoking, TokenExchangeGrant.<App, Person>builder().clock(clock).build())
            .handleTokenRequest(
                post(
                    "agent",
                    "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                        + "&subject_token=subject&subject_token_type="
                        + TokenExchangeGrant.ACCESS_TOKEN_TYPE,
                    proof(key)));
    assertEquals(2, revoking.exchangedReads);
    assertEquals(400, response.status(), response.bodyText());
    assertEquals("invalid_grant", json(response).get("error"));
  }

  @Test
  void aLostClientCredentialsTokenIsAServerError() throws Exception {
    class LosingStore extends ForwardingTokenStore<App, Person> {
      LosingStore() {
        super(store);
      }

      @Override
      public @Nullable Token<App, Person> getToken(String accessToken) {
        return null;
      }
    }
    HttpResponse response =
        grantServer(new LosingStore(), ClientCredentialsGrant.<App, Person>builder().build())
            .handleTokenRequest(post("svc", "grant_type=client_credentials", proof(key)));
    assertEquals(500, response.status(), response.bodyText());
    assertEquals("server_error", json(response).get("error"));
  }

  private AuthorizationServer<App, Person, GrantServices<App, Person>> grantServer(
      TokenStore<App, Person> tokens, Grant<App, Person, GrantServices<App, Person>> grant) {
    var context =
        AuthorizationServerContext.builder(
                GrantServices.of(
                    clients, tokens, services.tokenPolicy(), services.tokenGenerator()))
            .issuer(ISSUER)
            .build();
    return AuthorizationServer.<App, Person, GrantServices<App, Person>>builder(context)
        .clock(clock)
        .grant(grant)
        .dpop(verifier)
        .build();
  }

  private AuthorizationServer<App, Person, AuthorizationCodeGrantServices<App, Person>> codeServer(
      AuthorizationCodeTokenStore<App, Person> tokens) {
    var context =
        AuthorizationServerContext.builder(
                AuthorizationCodeGrantServices.of(
                    clients, tokens, services.tokenPolicy(), services.tokenGenerator(), codes))
            .issuer(ISSUER)
            .build();
    return AuthorizationServer.<App, Person, AuthorizationCodeGrantServices<App, Person>>builder(
            context)
        .clock(clock)
        .grant(AuthorizationCodeGrant.<App, Person>builder().clock(clock).build())
        .dpop(verifier)
        .build();
  }

  @Test
  void requiresAPublicClientsRefreshProofFromTheSameKey() throws Exception {
    Token<App, Person> token =
        Token.<App, Person>builder(Secret.of("at-1"), SPA)
            .user(USER)
            .scope(Scope.of("read"))
            .accessTokenExpiresAt(clock.instant().plus(Duration.ofMinutes(5)))
            .confirmation(new TokenConfirmation(key.thumbprint()))
            .build();
    store.saveRefreshToken(RefreshToken.of(token, Secret.of("rt-1")));
    AuthorizationServer<App, Person, Services> server = server();
    String body = "grant_type=refresh_token&client_id=spa&refresh_token=rt-1";
    HttpResponse none = server.handleTokenRequest(post("spa", body, null));
    assertEquals("invalid_grant", json(none).get("error"));
    HttpResponse other = server.handleTokenRequest(post("spa", body, proof(DpopKey.generate())));
    assertEquals("invalid_grant", json(other).get("error"));
    HttpResponse same = server.handleTokenRequest(post("spa", body, proof(key)));
    assertEquals(200, same.status(), same.bodyText());
    Map<String, @Nullable Object> refreshed = json(same);
    assertEquals("DPoP", refreshed.get("token_type"));
    RefreshToken<App, Person> next = store.getRefreshToken((String) refreshed.get("refresh_token"));
    assertEquals(key.thumbprint(), next.token().confirmation().jkt());
  }

  @Test
  void acceptsAUserInfoProofForABoundToken() throws Exception {
    Token<App, Person> token =
        Token.<App, Person>builder(Secret.of("ui-1"), SERVICE)
            .user(USER)
            .scope(Scope.of("openid"))
            .accessTokenExpiresAt(clock.instant().plus(Duration.ofMinutes(5)))
            .confirmation(new TokenConfirmation(key.thumbprint()))
            .build();
    store.save(token);
    HttpRequest request =
        HttpRequest.builder("GET", URI.create("https://internal.host/userinfo"))
            .header("authorization", "DPoP ui-1")
            .header("DPoP", key.proof("GET", ISSUER + "/userinfo", Secret.of("ui-1"), null, clock))
            .build();
    HttpResponse response = server().handleUserInfoRequest(request);
    assertEquals(200, response.status(), response.bodyText());
    assertEquals("u1", json(response).get("sub"));
  }

  @Test
  void advertisesEs256ProofsOnlyWithTheDpopOption() throws Exception {
    HttpRequest discovery =
        HttpRequest.builder("GET", URI.create(ISSUER + "/.well-known/oauth-authorization-server"))
            .build();
    assertEquals(
        List.of("ES256"),
        json(server().handleMetadataRequest(discovery)).get("dpop_signing_alg_values_supported"));
    assertFalse(
        json(builder(AuthorizationServerContext.builder(services).issuer(ISSUER).build())
                .build()
                .handleMetadataRequest(discovery))
            .containsKey("dpop_signing_alg_values_supported"));
    assertTrue(server().resolveEndpoints(discovery).containsKey(AuthorizationServerEndpoint.TOKEN));
  }
}
