package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.ActorClaim;
import com.udibo.oauth2.AuthenticatedClient;
import com.udibo.oauth2.AuthorizationCode;
import com.udibo.oauth2.AuthorizationCodeGrant;
import com.udibo.oauth2.AuthorizationCodeGrantServices;
import com.udibo.oauth2.AuthorizationCodeService;
import com.udibo.oauth2.AuthorizationCodeTokenStore;
import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientAuthenticationMethod;
import com.udibo.oauth2.CodeExchangeOutcome;
import com.udibo.oauth2.CodeReuseEvent;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.Form;
import com.udibo.oauth2.GenerateAuthorizationCodeRequest;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.Pkce;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenRequest;
import com.udibo.oauth2.TokenRequestBinding;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.User;
import com.udibo.oauth2.http.HttpRequest;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

class AuthorizationCodeGrantTest {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  private static final App CLIENT = new App("client-1");
  private static final App PUBLIC = new App("public-1");
  private static final Person USER = new Person("u1");
  private static final String RESOURCE = "https://api.example.test/";

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryUserService<Person> users = MemoryUserService.create();
  private final MemoryClientService<App, Person> clients = MemoryClientService.create(users);
  private final MemoryAuthorizationCodeService<App, Person> codes =
      MemoryAuthorizationCodeService.create(clock, Duration.ofMinutes(10));
  private final MemoryTokenStore<App, Person> store = MemoryTokenStore.create(codes, clock);
  private final List<CodeReuseEvent<App>> reuse = new ArrayList<>();
  private final Secret verifier = Pkce.generateCodeVerifier();

  AuthorizationCodeGrantTest() throws Exception {
    users.register(USER, "user1", Secret.of("pw"));
    clients.register(CLIENT, Secret.of("s3cret"), USER.id());
    clients.register(PUBLIC);
  }

  private AuthorizationCodeGrantServices<App, Person> services(
      AuthorizationCodeService<App, Person> codeService,
      AuthorizationCodeTokenStore<App, Person> tokens) {
    return AuthorizationCodeGrantServices.of(
        clients,
        tokens,
        DefaultTokenPolicy.<App, Person>builder().clock(clock).build(),
        TokenGenerator.opaque(),
        codeService);
  }

  private AuthorizationCodeGrantServices<App, Person> services() {
    return services(codes, store);
  }

  private AuthorizationCodeGrant.Builder<App, Person> builder() {
    return AuthorizationCodeGrant.<App, Person>builder().clock(clock).onCodeReuse(reuse::add);
  }

  private AuthorizationCode<App, Person> code(
      AuthorizationCodeGrant<App, Person> grant,
      GenerateAuthorizationCodeRequest.Builder<App, Person> request)
      throws Exception {
    return grant.generateAuthorizationCode(request.build(), services());
  }

  private GenerateAuthorizationCodeRequest.Builder<App, Person> pkce(App client) {
    return GenerateAuthorizationCodeRequest.builder(client, USER)
        .scope(Scope.of("read", "offline_access"))
        .redirectUri("https://app.test/callback")
        .challenge(Pkce.codeChallenge(verifier), Pkce.S256);
  }

  private static TokenRequest request(@Nullable String basic, String... pairs) {
    HttpRequest.Builder http = HttpRequest.builder("POST", URI.create("https://as.test/token"));
    if (basic != null) {
      http.header("authorization", basic);
    }
    List<String> all = new ArrayList<>(List.of("grant_type", "authorization_code"));
    all.addAll(List.of(pairs));
    return TokenRequest.of(http.build(), Form.of(all.toArray(String[]::new)));
  }

  private TokenRequest exchangeRequest(AuthorizationCode<App, Person> code, String... more) {
    List<String> pairs =
        new ArrayList<>(
            List.of(
                "code",
                code.code().expose(),
                "redirect_uri",
                "https://app.test/callback",
                "code_verifier",
                verifier.expose()));
    pairs.addAll(List.of(more));
    return request(BasicAuth.encode("client-1", "s3cret"), pairs.toArray(String[]::new));
  }

  private static AuthenticatedClient<App> confidential() {
    return new AuthenticatedClient<>(CLIENT, ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
  }

  private static AuthenticatedClient<App> publicClient() {
    return new AuthenticatedClient<>(PUBLIC, ClientAuthenticationMethod.NONE);
  }

  private IssuedToken<App, Person> exchange(
      AuthorizationCodeGrant<App, Person> grant,
      TokenRequest request,
      AuthenticatedClient<App> client,
      AuthorizationCodeGrantServices<App, Person> services)
      throws Exception {
    return grant.token(request, services, client, TokenRequestBinding.NONE);
  }

  private IssuedToken<App, Person> exchange(
      AuthorizationCodeGrant<App, Person> grant, TokenRequest request) throws Exception {
    return exchange(grant, request, confidential(), services());
  }

  private static OAuth2Exception refused(Executable call) {
    return assertThrows(OAuth2Exception.class, call);
  }

  private static void refused(ErrorCode.Standard code, String description, Executable call) {
    OAuth2Exception e = refused(call);
    assertEquals(code, e.code());
    if (code == ErrorCode.Standard.SERVER_ERROR) {
      // A server error's description stays out of the response; the message keeps it for logs.
      assertTrue(
          String.valueOf(e.getMessage()).contains(description),
          () -> e.getMessage() + " should name " + description);
    } else {
      assertEquals(description, e.description());
    }
  }

  @Test
  void describesItself() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().build();
    assertEquals("authorization_code", grant.grantType());
    assertTrue(grant.issuesIdToken());
    assertEquals(List.of("code", "redirect_uri", "code_verifier"), grant.singletonParameters());
    assertTrue(grant.settings().allowRefreshToken());
    assertTrue(grant.requirePkce());
    assertNull(grant.resourcePolicy());
    assertTrue(grant.validateChallengeMethod("S256"));
    assertFalse(grant.validateChallengeMethod("plain"));
    AuthorizationCodeGrant<App, Person> loose =
        AuthorizationCodeGrant.<App, Person>builder()
            .allowRefreshToken(false)
            .requirePkce(false)
            .resourceIndicators((c, u, r, s, ctx) -> true)
            .build();
    assertFalse(loose.settings().allowRefreshToken());
    assertFalse(loose.requirePkce());
    assertNotNull(loose.resourcePolicy());
  }

  @Test
  void findsTheClient() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().build();
    assertEquals(CLIENT, grant.getClient("client-1", clients));
    refused(
        ErrorCode.Standard.INVALID_CLIENT,
        "client not found",
        () -> grant.getClient("nobody", clients));
  }

  @Test
  void authenticatesConfidentialAndPublicClients() throws Exception {
    AuthorizationCodeGrant<App, Person> strict = builder().build();
    AuthorizationCodeGrant<App, Person> lenient =
        builder().requireClientAuthentication(false).build();
    TokenRequest basic = request(BasicAuth.encode("client-1", "s3cret"), "code", "x");
    assertEquals(
        ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
        strict.authenticateClient(basic, services()).method());
    TokenRequest pub =
        request(null, "code", "x", "client_id", "public-1", "code_verifier", verifier.expose());
    AuthenticatedClient<App> found = lenient.authenticateClient(pub, services());
    assertEquals(PUBLIC, found.client());
    assertEquals(ClientAuthenticationMethod.NONE, found.method());
    TokenRequest unknown =
        request(null, "code", "x", "client_id", "nobody", "code_verifier", verifier.expose());
    refused(
        ErrorCode.Standard.INVALID_CLIENT,
        "client authentication failed",
        () -> lenient.authenticateClient(unknown, services()));
    // Without a verifier, a public client still has to authenticate.
    TokenRequest bare = request(null, "code", "x", "client_id", "public-1", "code_verifier", "");
    assertEquals(PUBLIC, lenient.authenticateClient(bare, services()).client());
  }

  @Test
  void generatesAndSavesCodes() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().build();
    AuthorizationCode<App, Person> code =
        code(
            grant,
            GenerateAuthorizationCodeRequest.builder(CLIENT, USER)
                .redirectUri("")
                .challenge(Pkce.codeChallenge(verifier), null)
                .nonce(""));
    assertNull(code.redirectUri());
    assertEquals(Pkce.codeChallenge(verifier), code.challenge());
    assertNull(code.challengeMethod());
    assertNull(code.nonce());
    assertNotNull(codes.get(code.code().expose()));
    AuthorizationCode<App, Person> full = code(grant, pkce(CLIENT).nonce("n-1"));
    assertEquals("n-1", full.nonce());
    assertEquals(Pkce.S256, full.challengeMethod());
  }

  @Test
  void dropsOfflineAccessFromADelegatedCode() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().build();
    ActorClaim actor = new ActorClaim("agent", "client-1", null);
    AuthorizationCode<App, Person> code = code(grant, pkce(CLIENT).actor(actor));
    assertEquals(Scope.of("read"), code.scope());
    assertEquals(actor, code.actor());
    AuthorizationCode<App, Person> noScope =
        code(
            grant,
            GenerateAuthorizationCodeRequest.builder(CLIENT, USER)
                .challenge(Pkce.codeChallenge(verifier), Pkce.S256)
                .actor(actor));
    assertNull(noScope.scope());
  }

  @Test
  void refusesAResourceWithoutResourceIndicators() {
    AuthorizationCodeGrant<App, Person> grant = builder().build();
    refused(
        ErrorCode.Standard.SERVER_ERROR,
        "resource requires resourceIndicators",
        () -> code(grant, pkce(CLIENT).resource(RESOURCE)));
  }

  /** A code service that drops the resource and actor, on save, on read, or both. */
  private static final class Dropping implements AuthorizationCodeService<App, Person> {
    private final MemoryAuthorizationCodeService<App, Person> backing;
    private final boolean onSave;
    private final boolean onRead;
    private final boolean failRevoke;

    Dropping(
        MemoryAuthorizationCodeService<App, Person> backing,
        boolean onSave,
        boolean onRead,
        boolean failRevoke) {
      this.backing = backing;
      this.onSave = onSave;
      this.onRead = onRead;
      this.failRevoke = failRevoke;
    }

    private static AuthorizationCode<App, Person> dropped(AuthorizationCode<App, Person> code) {
      return code.toBuilder().resource(null).actor(null).build();
    }

    @Override
    public @Nullable AuthorizationCode<App, Person> get(String code) throws Exception {
      AuthorizationCode<App, Person> found = backing.get(code);
      return found == null || !onRead ? found : dropped(found);
    }

    @Override
    public AuthorizationCode<App, Person> save(AuthorizationCode<App, Person> code)
        throws Exception {
      AuthorizationCode<App, Person> saved = backing.save(code);
      return onSave ? dropped(saved) : saved;
    }

    @Override
    public boolean revoke(String code) throws Exception {
      if (failRevoke) {
        throw new IllegalStateException("revoke failed");
      }
      return backing.revoke(code);
    }
  }

  @Test
  void refusesACodeStoreThatDropsTheResourceOrActor() throws Exception {
    AuthorizationCodeGrant<App, Person> grant =
        builder().resourceIndicators((c, u, r, s, ctx) -> true).build();
    ActorClaim actor = new ActorClaim("agent", "client-1", null);
    for (boolean[] mode :
        new boolean[][] {{true, false, false}, {false, true, false}, {false, true, true}}) {
      Dropping dropping = new Dropping(codes, mode[0], mode[1], mode[2]);
      AuthorizationCodeGrantServices<App, Person> services = services(dropping, store);
      refused(
          ErrorCode.Standard.SERVER_ERROR,
          "authorization code storage did not preserve resource",
          () -> grant.generateAuthorizationCode(pkce(CLIENT).resource(RESOURCE).build(), services));
      refused(
          ErrorCode.Standard.SERVER_ERROR,
          "authorization code storage did not preserve actor",
          () -> grant.generateAuthorizationCode(pkce(CLIENT).actor(actor).build(), services));
    }
    AuthorizationCode<App, Person> kept = code(grant, pkce(CLIENT).resource(RESOURCE));
    assertEquals(RESOURCE, kept.resource());
  }

  @Test
  void exchangesACodeForTokens() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().build();
    AuthorizationCode<App, Person> code = code(grant, pkce(CLIENT).nonce("n-1"));
    IssuedToken<App, Person> issued = exchange(grant, exchangeRequest(code));
    assertTrue(issued instanceof IssuedToken.WithRefresh<App, Person>, "a refresh token");
    RefreshToken<App, Person> refresh = ((IssuedToken.WithRefresh<App, Person>) issued).refresh();
    assertNotNull(refresh);
    Token<App, Person> token = issued.token();
    assertEquals("n-1", token.nonce());
    assertEquals(code.code().expose(), token.code().expose());
    assertNotNull(token.codeVerifierHash());
    assertNull(codes.get(code.code().expose()), "the code is spent");
    assertNotNull(store.getToken(token.accessToken().expose()));
  }

  @Test
  void exchangesWithoutPkceForAConfidentialOidcClient() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().requirePkce(false).build();
    AuthorizationCode<App, Person> code =
        code(
            grant,
            GenerateAuthorizationCodeRequest.builder(CLIENT, USER)
                .scope(Scope.of("openid"))
                .nonce("n-1"));
    IssuedToken<App, Person> issued =
        exchange(
            grant, request(BasicAuth.encode("client-1", "s3cret"), "code", code.code().expose()));
    assertNull(issued.token().codeVerifierHash());
    assertEquals("n-1", issued.token().nonce());
  }

  @Test
  void directIssuanceRequiresABinding() {
    AuthorizationCodeGrant<App, Person> optional = builder().requirePkce(false).build();
    for (App client : List.of(PUBLIC, new App("unknown"), CLIENT)) {
      GenerateAuthorizationCodeRequest.Builder<App, Person> request =
          GenerateAuthorizationCodeRequest.builder(client, USER)
              .scope(Scope.of("openid"))
              .nonce("n1");
      AuthorizationCodeGrant<App, Person> grant =
          client.equals(CLIENT) ? builder().build() : optional;
      assertEquals(ErrorCode.Standard.INVALID_REQUEST, refused(() -> code(grant, request)).code());
    }
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST,
        refused(() ->
                code(optional, GenerateAuthorizationCodeRequest.builder(CLIENT, USER).nonce("n1")))
            .code());
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST,
        refused(() ->
                code(
                    optional,
                    GenerateAuthorizationCodeRequest.builder(CLIENT, USER)
                        .scope(Scope.of("openid"))))
            .code());
  }

  private AuthorizationCode<App, Person> storedWithoutPkce(
      App client, @Nullable Scope scope, @Nullable String nonce) {
    return codes.save(
        AuthorizationCode.builder(
                Secret.of(java.util.UUID.randomUUID().toString()),
                clock.instant().plusSeconds(60),
                client,
                USER)
            .scope(scope)
            .nonce(nonce)
            .build());
  }

  @Test
  void refusesStoredCodesWithoutABindingWhenPkceIsOptional() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().requirePkce(false).build();
    for (AuthorizationCode<App, Person> code :
        List.of(
            storedWithoutPkce(CLIENT, Scope.of("openid"), null),
            storedWithoutPkce(CLIENT, null, "n1"),
            storedWithoutPkce(PUBLIC, Scope.of("openid"), "n1"))) {
      AuthenticatedClient<App> client =
          code.client().equals(PUBLIC) ? publicClient() : confidential();
      refused(
          ErrorCode.Standard.INVALID_GRANT,
          "invalid OpenID Connect binding",
          () -> exchange(grant, request(null, "code", code.code().expose()), client, services()));
    }
  }

  @Test
  void refusesMalformedOrUnknownCodes() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().build();
    refused(
        ErrorCode.Standard.INVALID_REQUEST,
        "code parameter required",
        () -> exchange(grant, request(null)));
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "invalid code",
        () -> exchange(grant, request(null, "code", Secret.PLACEHOLDER)));
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "invalid code",
        () -> exchange(grant, request(null, "code", "unknown")));
    assertEquals(List.of(), reuse);
  }

  @Test
  void refusesAnExpiredCode() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().build();
    AuthorizationCode<App, Person> code = code(grant, pkce(CLIENT));
    clock.advance(Duration.ofMinutes(11));
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "invalid code",
        () -> exchange(grant, exchangeRequest(code)));
  }

  @Test
  void checksTheVerifier() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().build();
    AuthorizationCode<App, Person> code = code(grant, pkce(CLIENT));
    TokenRequest shortVerifier =
        request(
            null,
            "code",
            code.code().expose(),
            "redirect_uri",
            "https://app.test/callback",
            "code_verifier",
            "short");
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST, refused(() -> exchange(grant, shortVerifier)).code());
    assertNull(codes.get(code.code().expose()), "a failed exchange consumes its code");

    AuthorizationCode<App, Person> other = code(grant, pkce(CLIENT));
    TokenRequest wrong =
        request(
            null,
            "code",
            other.code().expose(),
            "redirect_uri",
            "https://app.test/callback",
            "code_verifier",
            Pkce.generateCodeVerifier().expose());
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "code_verifier verification failed",
        () -> exchange(grant, wrong));

    AuthorizationCode<App, Person> missing = code(grant, pkce(CLIENT));
    refused(
        ErrorCode.Standard.INVALID_REQUEST,
        "code_verifier required",
        () ->
            exchange(
                grant,
                request(
                    null,
                    "code",
                    missing.code().expose(),
                    "redirect_uri",
                    "https://app.test/callback")));

    AuthorizationCode<App, Person> noChallenge = storedWithoutPkce(CLIENT, null, null);
    refused(
        ErrorCode.Standard.INVALID_REQUEST,
        "PKCE is required for this grant",
        () -> exchange(grant, request(null, "code", noChallenge.code().expose())));

    AuthorizationCode<App, Person> unchallenged = storedWithoutPkce(CLIENT, null, null);
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "code_verifier verification failed",
        () ->
            exchange(
                grant,
                request(
                    null,
                    "code",
                    unchallenged.code().expose(),
                    "code_verifier",
                    verifier.expose())));
  }

  @Test
  void refusesAChallengeMethodItNoLongerImplements() throws Exception {
    AuthorizationCodeGrant<App, Person> issuing = builder().build();
    AuthorizationCode<App, Person> code = code(issuing, pkce(CLIENT));
    AuthorizationCodeGrant<App, Person> grant = builder().challengeMethods(Map.of()).build();
    refused(
        ErrorCode.Standard.SERVER_ERROR,
        "code_challenge_method not implemented",
        () -> exchange(grant, exchangeRequest(code)));
  }

  @Test
  void refusesAnotherClientsCode() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().build();
    AuthorizationCode<App, Person> code = code(grant, pkce(PUBLIC));
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "code was issued to another client",
        () -> exchange(grant, exchangeRequest(code)));
  }

  @Test
  void checksTheRedirectUri() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().build();
    AuthorizationCode<App, Person> missing = code(grant, pkce(CLIENT));
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "redirect_uri parameter required",
        () ->
            exchange(
                grant,
                request(
                    null, "code", missing.code().expose(), "code_verifier", verifier.expose())));
    AuthorizationCode<App, Person> wrong = code(grant, pkce(CLIENT));
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "incorrect redirect_uri",
        () ->
            exchange(
                grant,
                request(
                    null,
                    "code",
                    wrong.code().expose(),
                    "redirect_uri",
                    "https://evil.test/callback",
                    "code_verifier",
                    verifier.expose())));
    AuthorizationCode<App, Person> unexpected =
        code(
            grant,
            GenerateAuthorizationCodeRequest.builder(CLIENT, USER)
                .challenge(Pkce.codeChallenge(verifier), Pkce.S256));
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "did not expect redirect_uri parameter",
        () -> exchange(grant, exchangeRequest(unexpected)));
    AuthorizationCode<App, Person> empty =
        code(
            grant,
            GenerateAuthorizationCodeRequest.builder(CLIENT, USER)
                .challenge(Pkce.codeChallenge(verifier), Pkce.S256));
    assertNotNull(
        exchange(
            grant,
            request(
                null,
                "code",
                empty.code().expose(),
                "redirect_uri",
                "",
                "code_verifier",
                verifier.expose())));
  }

  @Test
  void keepsTheCodesResource() throws Exception {
    AuthorizationCodeGrant<App, Person> grant =
        builder().resourceIndicators((c, u, r, s, ctx) -> true).build();
    AuthorizationCode<App, Person> code = code(grant, pkce(CLIENT).resource(RESOURCE));
    IssuedToken<App, Person> issued = exchange(grant, exchangeRequest(code, "resource", RESOURCE));
    assertEquals(RESOURCE, issued.token().resource());
    AuthorizationCode<App, Person> other = code(grant, pkce(CLIENT).resource(RESOURCE));
    refused(
        ErrorCode.Standard.INVALID_TARGET,
        "invalid resource",
        () -> exchange(grant, exchangeRequest(other, "resource", "https://other.test/")));
    AuthorizationCode<App, Person> none = code(grant, pkce(CLIENT));
    assertNull(exchange(grant, exchangeRequest(none)).token().resource());
  }

  @Test
  void carriesTheActorOntoTheToken() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().build();
    ActorClaim actor = new ActorClaim("agent", "client-1", null);
    AuthorizationCode<App, Person> code = code(grant, pkce(CLIENT).actor(actor));
    IssuedToken<App, Person> issued = exchange(grant, exchangeRequest(code));
    assertEquals(actor, issued.token().actor());
  }

  /** A token store that drops the actor on read, or on the saved token too. */
  private static final class ActorDropping extends ForwardingTokenStore<App, Person>
      implements AuthorizationCodeTokenStore<App, Person> {
    private final MemoryTokenStore<App, Person> backing;
    private final boolean onExchange;
    private final boolean revokeOnRead;
    private final boolean failRevoke;

    ActorDropping(
        MemoryTokenStore<App, Person> backing,
        boolean onExchange,
        boolean revokeOnRead,
        boolean failRevoke) {
      super(backing);
      this.backing = backing;
      this.onExchange = onExchange;
      this.revokeOnRead = revokeOnRead;
      this.failRevoke = failRevoke;
    }

    @Override
    public CodeExchangeOutcome<App, Person> exchangeCode(
        String code,
        AuthorizationCode<App, Person> authorizationCode,
        IssuedToken<App, Person> token)
        throws Exception {
      CodeExchangeOutcome<App, Person> outcome =
          backing.exchangeCode(code, authorizationCode, token);
      if (onExchange && outcome instanceof CodeExchangeOutcome.Exchanged<App, Person> e) {
        return new CodeExchangeOutcome.Exchanged<>(
            new IssuedToken.Access<>(e.token().token().toBuilder().actor(null).build()));
      }
      return outcome;
    }

    @Override
    public boolean revokeCode(
        String code, @Nullable App client, @Nullable String codeVerifierHash) {
      return backing.revokeCode(code, client, codeVerifierHash);
    }

    @Override
    public @Nullable Token<App, Person> getToken(String accessToken) {
      if (revokeOnRead) {
        return null;
      }
      Token<App, Person> found = backing.getToken(accessToken);
      return found == null ? null : found.toBuilder().actor(null).build();
    }

    @Override
    public boolean revoke(String value, TokenTypeHint tokenType) {
      if (failRevoke) {
        throw new IllegalStateException("revoke failed");
      }
      return backing.revoke(value, tokenType);
    }
  }

  @Test
  void refusesATokenStoreThatDropsTheActor() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().build();
    ActorClaim actor = new ActorClaim("agent", "client-1", null);
    for (boolean[] mode :
        new boolean[][] {{true, false, false}, {false, false, false}, {false, false, true}}) {
      AuthorizationCode<App, Person> code = code(grant, pkce(CLIENT).actor(actor));
      AuthorizationCodeGrantServices<App, Person> services =
          services(codes, new ActorDropping(store, mode[0], mode[1], mode[2]));
      refused(
          ErrorCode.Standard.SERVER_ERROR,
          "token storage did not preserve actor",
          () -> exchange(grant, exchangeRequest(code), confidential(), services));
    }
    AuthorizationCode<App, Person> revoked = code(grant, pkce(CLIENT).actor(actor));
    AuthorizationCodeGrantServices<App, Person> services =
        services(codes, new ActorDropping(store, false, true, false));
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "grant was revoked",
        () -> exchange(grant, exchangeRequest(revoked), confidential(), services));
  }

  @Test
  void aReplayRevokesTheTokenAndReportsIt() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().build();
    AuthorizationCode<App, Person> code = code(grant, pkce(CLIENT));
    IssuedToken<App, Person> issued = exchange(grant, exchangeRequest(code));
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "code already used",
        () -> exchange(grant, exchangeRequest(code)));
    assertNull(store.getToken(issued.token().accessToken().expose()));
    assertEquals(1, reuse.size());
    assertEquals(CLIENT, reuse.get(0).client());
    assertEquals(64, reuse.get(0).codeHash().length());
    // Nothing left to revoke: the replay is refused without a second report.
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "invalid code",
        () -> exchange(grant, exchangeRequest(code)));
    assertEquals(1, reuse.size());
  }

  @Test
  void aPublicReplayNeedsTheVerifierToRevoke() throws Exception {
    AuthorizationCodeGrant<App, Person> grant =
        AuthorizationCodeGrant.<App, Person>builder()
            .clock(clock)
            .onCodeReuse(e -> {
              reuse.add(e);
              throw new IllegalStateException("hook failed");
            })
            .build();
    AuthorizationCode<App, Person> code = code(grant, pkce(PUBLIC));
    TokenRequest redeem =
        request(
            null,
            "code",
            code.code().expose(),
            "redirect_uri",
            "https://app.test/callback",
            "code_verifier",
            verifier.expose());
    IssuedToken<App, Person> issued = exchange(grant, redeem, publicClient(), services());
    TokenRequest noVerifier = request(null, "code", code.code().expose());
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "invalid code",
        () -> exchange(grant, noVerifier, publicClient(), services()));
    TokenRequest wrongVerifier =
        request(
            null,
            "code",
            code.code().expose(),
            "code_verifier",
            Pkce.generateCodeVerifier().expose());
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "invalid code",
        () -> exchange(grant, wrongVerifier, publicClient(), services()));
    assertNotNull(store.getToken(issued.token().accessToken().expose()));
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "code already used",
        () -> exchange(grant, redeem, publicClient(), services()));
    assertNull(store.getToken(issued.token().accessToken().expose()));
    assertEquals(1, reuse.size(), "a failing hook is logged, not thrown");
  }

  /** A token store whose exchange answers a fixed outcome, or throws. */
  private static final class FixedExchange extends ForwardingTokenStore<App, Person>
      implements AuthorizationCodeTokenStore<App, Person> {
    private final MemoryTokenStore<App, Person> backing;
    private final @Nullable CodeExchangeOutcome<App, Person> outcome;

    FixedExchange(
        MemoryTokenStore<App, Person> backing, @Nullable CodeExchangeOutcome<App, Person> outcome) {
      super(backing);
      this.backing = backing;
      this.outcome = outcome;
    }

    @Override
    public CodeExchangeOutcome<App, Person> exchangeCode(
        String code,
        AuthorizationCode<App, Person> authorizationCode,
        IssuedToken<App, Person> token)
        throws Exception {
      if (outcome == null) {
        throw new IllegalStateException("store down");
      }
      return outcome;
    }

    @Override
    public boolean revokeCode(
        String code, @Nullable App client, @Nullable String codeVerifierHash) {
      return backing.revokeCode(code, client, codeVerifierHash);
    }
  }

  @Test
  void settlesTheStoresOtherAnswers() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().build();
    AuthorizationCode<App, Person> claimed = code(grant, pkce(CLIENT));
    AuthorizationCodeGrantServices<App, Person> claimedServices =
        services(codes, new FixedExchange(store, new CodeExchangeOutcome.Claimed<>()));
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "code already used",
        () -> exchange(grant, exchangeRequest(claimed), confidential(), claimedServices));

    AuthorizationCode<App, Person> refusedCode = code(grant, pkce(CLIENT));
    OAuth2Exception error = OAuth2Exception.of(ErrorCode.Standard.INVALID_SCOPE, "no");
    AuthorizationCodeGrantServices<App, Person> refusedServices =
        services(codes, new FixedExchange(store, new CodeExchangeOutcome.Refused<>(error)));
    assertEquals(
        error,
        refused(
            () -> exchange(grant, exchangeRequest(refusedCode), confidential(), refusedServices)));
    assertNull(codes.get(refusedCode.code().expose()), "a refused exchange consumes its code");

    AuthorizationCode<App, Person> failed = code(grant, pkce(CLIENT));
    AuthorizationCodeGrantServices<App, Person> failing =
        services(codes, new FixedExchange(store, null));
    assertThrows(
        Exception.class, () -> exchange(grant, exchangeRequest(failed), confidential(), failing));
  }

  @Test
  void aFailedExchangeWhoseCodeCannotBeConsumedIsStillRefused() throws Exception {
    AuthorizationCodeGrant<App, Person> grant = builder().build();
    AuthorizationCode<App, Person> code = code(grant, pkce(PUBLIC));
    AuthorizationCodeGrantServices<App, Person> services =
        services(new Dropping(codes, false, false, true), store);
    refused(
        ErrorCode.Standard.INVALID_GRANT,
        "code was issued to another client",
        () -> exchange(grant, exchangeRequest(code), confidential(), services));
    assertNotNull(codes.get(code.code().expose()));
  }
}
