package com.udibo.oauth2.testing.contract;

import static com.udibo.oauth2.testing.contract.AuthRequestFixtures.accessOf;
import static com.udibo.oauth2.testing.contract.AuthRequestFixtures.live;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.abort;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.udibo.oauth2.AuthenticatedClient;
import com.udibo.oauth2.AuthorizationCode;
import com.udibo.oauth2.AuthorizationCodeGrant;
import com.udibo.oauth2.AuthorizationCodeGrantServices;
import com.udibo.oauth2.AuthorizationCodeService;
import com.udibo.oauth2.AuthorizationCodeTokenStore;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientAuthenticationMethod;
import com.udibo.oauth2.CodeExchangeOutcome;
import com.udibo.oauth2.CodeReuseEvent;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.Form;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.Pkce;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenRequest;
import com.udibo.oauth2.TokenRequestBinding;
import com.udibo.oauth2.User;
import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.testing.contract.HoldPoint.Hold;
import com.udibo.oauth2.testing.contract.HoldPoint.Outcome;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code code-exchange} contract suite ({@code conformance/contracts/code-exchange.yaml}): the
 * atomic {@link AuthorizationCodeTokenStore#exchangeCode} under concurrent callers, and its
 * linearizability with {@link AuthorizationCodeTokenStore#revokeCode} through the authorization
 * code grant. Each case asserts the end state: the live tokens and whether the code can still be
 * claimed.
 *
 * <p>The store under test calls {@link CodeExchangeBarriers#afterClaim()} inside {@code
 * exchangeCode}, between its claim and its insert, so the suite can hold an exchange there. Only a
 * store whose {@code exchangeCode} never yields between them, such as {@code MemoryTokenStore},
 * answers {@code false} from {@link #exchangeAwaitsBarrier()}; the suite then runs those schedules
 * as overlapping calls.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 * @param <TStore> the store type
 */
public interface CodeExchangeContract<
    TClient extends Client,
    TUser extends User,
    TStore extends AuthorizationCodeTokenStore<TClient, TUser>> {
  /** Concurrent callers in the race cases. */
  int CONCURRENT_CALLERS = 8;

  /**
   * Fresh services for one case, the token store calling {@code barriers.afterClaim()} between its
   * claim and its insert.
   *
   * @param barriers the suite's barrier
   * @return the code service and the token store under test
   * @throws Exception when they cannot be built
   */
  CodeExchangeContractServices<TClient, TUser, TStore> newServices(CodeExchangeBarriers barriers)
      throws Exception;

  /**
   * A distinct client for {@code seq}.
   *
   * @param seq the sequence number
   * @return the client
   */
  TClient client(int seq);

  /**
   * A distinct user for {@code seq}.
   *
   * @param seq the sequence number
   * @return the user
   */
  TUser user(int seq);

  /**
   * Whether {@code exchangeCode} calls the barrier. {@code true} by default.
   *
   * @return whether exchanges can be held
   */
  default boolean exchangeAwaitsBarrier() {
    return true;
  }

  /**
   * How long the suite lets a call run against a held exchange before releasing it. 100
   * milliseconds by default.
   *
   * @return the wait
   */
  default Duration blockedAfter() {
    return Duration.ofMillis(100);
  }

  /**
   * Whether {@code revokeCode} checks its {@code codeVerifierHash}. {@code true} by default.
   *
   * @return whether the verifier is checked
   */
  default boolean revokeCodeChecksVerifier() {
    return true;
  }

  /**
   * A resource whose exact round trip through {@code exchangeCode} to check, or {@code null} (the
   * default) to skip that case.
   *
   * @return the resource, or {@code null}
   */
  default @Nullable String supportedResource() {
    return null;
  }

  /**
   * The clock the suite builds its fixture times from. The system clock by default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  /**
   * For a durable store several processes share: new services onto the backing store {@code
   * services} set up, each with its own connection. {@code null} by default.
   *
   * @param services the services from {@link #newServices}
   * @return a new handle, or {@code null}
   * @throws Exception when it cannot be opened
   */
  default @Nullable CodeExchangeContractServices<TClient, TUser, TStore> openHandle(
      CodeExchangeContractServices<TClient, TUser, TStore> services) throws Exception {
    return null;
  }

  /**
   * Closes a handle {@link #openHandle} opened. Does nothing by default.
   *
   * @param handle the handle
   * @throws Exception when it cannot be closed
   */
  default void closeHandle(CodeExchangeContractServices<TClient, TUser, TStore> handle)
      throws Exception {}

  /**
   * A token built from {@code token} that the store cannot persist, for example one whose client's
   * {@code id()} throws when the store reads it. {@code null} by default, which aborts the
   * persistence-failure case as not covered.
   *
   * @param token a valid token
   * @return the unpersistable token, or {@code null}
   */
  default @Nullable Token<TClient, TUser> unpersistable(Token<TClient, TUser> token) {
    return null;
  }

  /** One case's services, with the verifiers of the codes it saved. */
  private Fixture<TClient, TUser, TStore> fixture(HoldPoint barrier) throws Exception {
    return new Fixture<>(newServices(barrier));
  }

  private AuthorizationCode<TClient, TUser> savedCode(Fixture<TClient, TUser, TStore> f)
      throws Exception {
    AuthorizationCodeService<TClient, TUser> codes = f.services.authorizationCodeService();
    Secret verifier = Pkce.generateCodeVerifier();
    AuthorizationCode<TClient, TUser> code =
        AuthorizationCode.builder(
                Secret.of(codes.generateCode(client(1), user(1), null)),
                codes.expiresAt(client(1), user(1), null),
                client(1),
                user(1))
            .challenge(Pkce.codeChallenge(verifier))
            .challengeMethod(Pkce.S256)
            .build();
    f.verifiers.put(code.code().expose(), verifier.expose());
    codes.save(code);
    return code;
  }

  private Token<TClient, TUser> tokenFor(
      Fixture<TClient, TUser, TStore> f, AuthorizationCode<TClient, TUser> code) {
    String verifier = f.verifiers.get(code.code().expose());
    return Token.<TClient, TUser>builder(Secret.of(UUID.randomUUID().toString()), client(1))
        .user(user(1))
        .accessTokenExpiresAt(clock().instant().plusSeconds(60))
        .code(code.code())
        .codeVerifierHash(verifier == null ? null : Crypto.sha256Hex(verifier))
        .build();
  }

  /** Exchanges and answers the saved token, or {@code null} when the code was claimed. */
  private static <TClient extends Client, TUser extends User>
      @Nullable Token<TClient, TUser> exchange(
          AuthorizationCodeTokenStore<TClient, TUser> store,
          AuthorizationCode<TClient, TUser> code,
          Token<TClient, TUser> token)
          throws Exception {
    CodeExchangeOutcome<TClient, TUser> outcome =
        store.exchangeCode(code.code().expose(), code, new IssuedToken.Access<>(token));
    return switch (outcome) {
      case CodeExchangeOutcome.Exchanged<TClient, TUser> e -> e.token().token();
      case CodeExchangeOutcome.Claimed<TClient, TUser> c -> null;
      case CodeExchangeOutcome.Refused<TClient, TUser> r ->
          throw new AssertionError(
              "exchangeCode refused a token the suite expects it to save: "
                  + r.error().description());
    };
  }

  private boolean claimable(
      Fixture<TClient, TUser, TStore> f, AuthorizationCode<TClient, TUser> code) throws Exception {
    return f.services.authorizationCodeService().get(code.code().expose()) != null;
  }

  private static String unheld() {
    return "exchangeCode settled without calling barriers.afterClaim(); wire the barrier into"
        + " exchangeCode between its claim and its insert, or, only if exchangeCode never yields"
        + " between them, answer false from exchangeAwaitsBarrier()";
  }

  private AuthorizationCodeGrant<TClient, TUser> codeGrant(
      List<CodeReuseEvent<TClient>> reuseEvents) {
    return AuthorizationCodeGrant.<TClient, TUser>builder()
        .clock(clock())
        .requirePkce(false)
        .onCodeReuse(reuseEvents::add)
        .build();
  }

  private Token<TClient, TUser> redeem(
      Fixture<TClient, TUser, TStore> f,
      AuthorizationCodeGrant<TClient, TUser> grant,
      AuthorizationCode<TClient, TUser> code)
      throws Exception {
    String verifier = f.verifiers.get(code.code().expose());
    if (verifier == null) {
      throw new AssertionError("the suite saved no verifier for this code");
    }
    TokenRequest request =
        TokenRequest.of(
            HttpRequest.builder("POST", URI.create("https://as.test/token")).build(),
            Form.of(
                "grant_type",
                "authorization_code",
                "code",
                code.code().expose(),
                "client_id",
                client(1).id(),
                "code_verifier",
                verifier));
    AuthorizationCodeGrantServices<TClient, TUser> services =
        AuthorizationCodeGrantServices.of(
            Refresher.noClients(),
            f.services.tokenService(),
            DefaultTokenPolicy.<TClient, TUser>builder().clock(clock()).build(),
            TokenGenerator.opaque(),
            f.services.authorizationCodeService());
    return grant
        .token(
            request,
            services,
            new AuthenticatedClient<>(client(1), ClientAuthenticationMethod.NONE),
            TokenRequestBinding.NONE)
        .token();
  }

  private static void assertInvalidGrant(@Nullable Throwable failure) {
    assertEquals(
        ErrorCode.Standard.INVALID_GRANT, assertInstanceOf(OAuth2Exception.class, failure).code());
  }

  /**
   * Claims the code and saves its token in one call, findable by the code.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Claims the code and saves its token in one call, findable by the code"
          + " [contract:code-exchange/claims-code-saves-token-call]")
  default void claimsAndSavesInOneCall() throws Exception {
    Fixture<TClient, TUser, TStore> f = fixture(new HoldPoint());
    TStore store = f.services.tokenService();
    AuthorizationCode<TClient, TUser> code = savedCode(f);
    Token<TClient, TUser> token = tokenFor(f, code);
    assertEquals(token.accessToken().expose(), accessOf(exchange(store, code, token)));
    assertFalse(claimable(f, code), "an exchanged code must be spent");
    assertFalse(f.services.authorizationCodeService().revoke(code.code().expose()));
    assertEquals(List.of(token.accessToken().expose()), live(store, List.of(token)));
    assertTrue(
        store.revokeCode(code.code().expose(), client(1), null),
        "revokeCode must find the token exchangeCode saved by its code");
    assertEquals(List.of(), live(store, List.of(token)));
  }

  /**
   * Keeps the code's resource on the token it saves.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Keeps the code's resource on the token it saves"
          + " [contract:code-exchange/keeps-codes-resource-token-saves]")
  default void keepsTheResource() throws Exception {
    String resource = supportedResource();
    assumeTrue(resource != null, "no supportedResource()");
    Fixture<TClient, TUser, TStore> f = fixture(new HoldPoint());
    TStore store = f.services.tokenService();
    AuthorizationCode<TClient, TUser> code = savedCode(f).toBuilder().resource(resource).build();
    Token<TClient, TUser> token = tokenFor(f, code).toBuilder().resource(resource).build();
    Token<TClient, TUser> saved = exchange(store, code, token);
    assertEquals(resource, saved == null ? null : saved.resource());
    Token<TClient, TUser> readBack = store.getToken(token.accessToken().expose());
    assertEquals(
        resource,
        readBack == null ? null : readBack.resource(),
        "a store must retain the binding, not just return its input");
  }

  /**
   * Revokes the token it saved for the codeVerifierHash it was saved with.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Revokes the token it saved for the codeVerifierHash it was saved with"
          + " [contract:code-exchange/revokes-token-saved-codeverifierhash-was]")
  default void revokesForTheSavedVerifier() throws Exception {
    Fixture<TClient, TUser, TStore> f = fixture(new HoldPoint());
    TStore store = f.services.tokenService();
    AuthorizationCode<TClient, TUser> code = savedCode(f);
    Token<TClient, TUser> token = tokenFor(f, code);
    exchange(store, code, token);
    assertTrue(
        store.revokeCode(code.code().expose(), client(1), token.codeVerifierHash()),
        "exchangeCode must persist codeVerifierHash with the token, or a replay with the"
            + " redeeming verifier cannot revoke it");
    assertEquals(List.of(), live(store, List.of(token)));
  }

  /**
   * Keeps the token's codeVerifierHash, so revokeCode refuses another verifier and revokes for its
   * own.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Keeps the token's codeVerifierHash, so revokeCode refuses another verifier and revokes for"
          + " its own [contract:code-exchange/keeps-tokens-codeverifierhash-so-revokecode]")
  default void keepsTheVerifierHash() throws Exception {
    assumeTrue(revokeCodeChecksVerifier(), "revokeCodeChecksVerifier() is false");
    Fixture<TClient, TUser, TStore> f = fixture(new HoldPoint());
    TStore store = f.services.tokenService();
    AuthorizationCode<TClient, TUser> code = savedCode(f);
    Token<TClient, TUser> token = tokenFor(f, code);
    exchange(store, code, token);
    assertFalse(
        store.revokeCode(
            code.code().expose(),
            client(1),
            Crypto.sha256Hex(Pkce.generateCodeVerifier().expose())),
        "a replay that does not present the redeeming verifier must revoke nothing");
    assertEquals(List.of(token.accessToken().expose()), live(store, List.of(token)));
    assertTrue(store.revokeCode(code.code().expose(), client(1), token.codeVerifierHash()));
    assertEquals(List.of(), live(store, List.of(token)));
  }

  /**
   * RevokeCode ignores the presented verifier (revokeCodeChecksVerifier: false): not covered here.
   */
  @Test
  @DisplayName(
      "RevokeCode ignores the presented verifier — a replay that names a public client, with any"
          + " verifier, revokes the token exchangeCode saved (revokeCodeChecksVerifier: false)"
          + " [contract:code-exchange/revokecode-ignores-presented-verifier-replay]")
  default void revokeCodeIgnoresTheVerifier() {
    assumeFalse(revokeCodeChecksVerifier(), "revokeCode checks the verifier");
    abort("revokeCode ignores the presented verifier: a public client's replay is not covered");
  }

  /**
   * Refuses a code that was already claimed or never stored, persisting nothing.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Refuses a code that was already claimed or never stored, persisting nothing"
          + " [contract:code-exchange/refuses-code-was-already-claimed]")
  default void refusesAClaimedOrUnknownCode() throws Exception {
    Fixture<TClient, TUser, TStore> f = fixture(new HoldPoint());
    TStore store = f.services.tokenService();
    AuthorizationCodeService<TClient, TUser> codes = f.services.authorizationCodeService();
    AuthorizationCode<TClient, TUser> claimed = savedCode(f);
    codes.revoke(claimed.code().expose());
    Token<TClient, TUser> afterClaim = tokenFor(f, claimed);
    AuthorizationCode<TClient, TUser> unknown =
        AuthorizationCode.builder(
                Secret.of(codes.generateCode(client(1), user(1), null)),
                claimed.expiresAt(),
                client(1),
                user(1))
            .build();
    Token<TClient, TUser> forUnknown = tokenFor(f, unknown);
    assertInstanceOf(
        CodeExchangeOutcome.Claimed.class,
        store.exchangeCode(claimed.code().expose(), claimed, new IssuedToken.Access<>(afterClaim)));
    assertInstanceOf(
        CodeExchangeOutcome.Claimed.class,
        store.exchangeCode(unknown.code().expose(), unknown, new IssuedToken.Access<>(forUnknown)));
    assertEquals(List.of(), live(store, List.of(afterClaim, forUnknown)));
  }

  /**
   * Keys the claim and the saved token on the presented code, not the record's.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Keys the claim and the saved token on the presented code, not the record's"
          + " [contract:code-exchange/keys-claim-saved-token-presented]")
  default void keysOnThePresentedCode() throws Exception {
    Fixture<TClient, TUser, TStore> f = fixture(new HoldPoint());
    TStore store = f.services.tokenService();
    AuthorizationCode<TClient, TUser> presented = savedCode(f);
    AuthorizationCode<TClient, TUser> other = savedCode(f);
    Token<TClient, TUser> token = tokenFor(f, presented);
    CodeExchangeOutcome<TClient, TUser> outcome =
        store.exchangeCode(
            presented.code().expose(),
            other,
            new IssuedToken.Access<>(token.toBuilder().code(other.code()).build()));
    assertInstanceOf(CodeExchangeOutcome.Exchanged.class, outcome);
    assertFalse(claimable(f, presented), "the presented code is spent");
    assertTrue(claimable(f, other), "a code the record names but nobody presented stays claimable");
    assertTrue(
        store.revokeCode(presented.code().expose(), client(1), null),
        "revokeCode must find the token by the presented code");
    assertNull(
        store.getToken(token.accessToken().expose()),
        "the token is revoked with the presented code");
  }

  /**
   * Gives concurrent exchanges of one code exactly one token.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Gives concurrent exchanges of one code exactly one token"
          + " [contract:code-exchange/gives-concurrent-exchanges-code-exactly]")
  default void concurrentExchangesGiveOneToken() throws Exception {
    Fixture<TClient, TUser, TStore> f = fixture(new HoldPoint());
    TStore store = f.services.tokenService();
    AuthorizationCode<TClient, TUser> code = savedCode(f);
    List<Token<TClient, TUser>> tokens = new ArrayList<>();
    for (int i = 0; i < CONCURRENT_CALLERS; i++) {
      tokens.add(tokenFor(f, code));
    }
    List<@Nullable Token<TClient, TUser>> results =
        AuthRequestFixtures.race(CONCURRENT_CALLERS, i -> exchange(store, code, tokens.get(i)));
    assertEquals(
        1,
        AuthRequestFixtures.winners(results).size(),
        "exchangeCode must claim its code once, however many callers race");
    assertEquals(1, live(store, tokens).size());
  }

  /**
   * Revokes the exchanged token when the code's own client replays it through the grant.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Revokes the exchanged token when the code's own client replays it through the grant"
          + " [contract:code-exchange/revokes-exchanged-token-codes-own]")
  default void aReplayThroughTheGrantRevokes() throws Exception {
    Fixture<TClient, TUser, TStore> f = fixture(new HoldPoint());
    AuthorizationCode<TClient, TUser> code = savedCode(f);
    List<CodeReuseEvent<TClient>> reuse = Collections.synchronizedList(new ArrayList<>());
    AuthorizationCodeGrant<TClient, TUser> grant = codeGrant(reuse);
    Token<TClient, TUser> issued = redeem(f, grant, code);
    Outcome<Token<TClient, TUser>> replay =
        HoldPoint.settle(Races.start(() -> redeem(f, grant, code)).result());
    assertInvalidGrant(replay.failure());
    assertEquals(List.of(), live(f.services.tokenService(), List.of(issued)));
    assertEquals(1, reuse.size());
  }

  /**
   * Leaves no live token when the code is replayed through the grant while its exchange is in
   * flight.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Leaves no live token when the code is replayed through the grant while its exchange is in"
          + " flight [contract:code-exchange/leaves-no-live-token-code]")
  default void aReplayDuringTheExchangeLeavesNoLiveToken() throws Exception {
    HoldPoint barrier = new HoldPoint();
    Fixture<TClient, TUser, TStore> f = fixture(barrier);
    AuthorizationCode<TClient, TUser> code = savedCode(f);
    List<CodeReuseEvent<TClient>> reuse = Collections.synchronizedList(new ArrayList<>());
    AuthorizationCodeGrant<TClient, TUser> grant = codeGrant(reuse);
    List<Outcome<Token<TClient, TUser>>> outcomes;
    if (exchangeAwaitsBarrier()) {
      Hold hold = barrier.arm();
      CompletableFuture<Token<TClient, TUser>> first =
          Races.start(() -> redeem(f, grant, code)).result();
      HoldPoint.untilHeld(hold, first, unheld());
      CompletableFuture<Token<TClient, TUser>> replay =
          Races.start(() -> redeem(f, grant, code)).result();
      HoldPoint.settledWithin(replay, blockedAfter());
      hold.open();
      outcomes = List.of(HoldPoint.settle(first), HoldPoint.settle(replay));
    } else {
      CompletableFuture<Token<TClient, TUser>> a =
          Races.start(() -> redeem(f, grant, code)).result();
      CompletableFuture<Token<TClient, TUser>> b =
          Races.start(() -> redeem(f, grant, code)).result();
      outcomes = List.of(HoldPoint.settle(a), HoldPoint.settle(b));
    }
    List<Token<TClient, TUser>> issued = new ArrayList<>();
    List<Throwable> refused = new ArrayList<>();
    for (Outcome<Token<TClient, TUser>> outcome : outcomes) {
      Throwable failure = outcome.failure();
      Token<TClient, TUser> value = outcome.value();
      if (failure != null) {
        refused.add(failure);
      } else if (value != null) {
        issued.add(value);
      }
    }
    assertEquals(1, issued.size());
    assertEquals(1, refused.size());
    assertInvalidGrant(refused.get(0));
    assertEquals(
        List.of(),
        live(f.services.tokenService(), issued),
        "a replay that lands while the exchange is between its claim and its insert must still"
            + " leave no live token issued from the code: revokeCode has to see the token, or the"
            + " replay has to wait for the exchange and lose the claim");
    assertEquals(1, reuse.size());
  }

  /**
   * Refuses a second exchange that starts while the first is held after its claim.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Refuses a second exchange that starts while the first is held after its claim"
          + " [contract:code-exchange/refuses-second-exchange-starts-first]")
  default void refusesASecondExchangeDuringAHeldOne() throws Exception {
    assumeTrue(exchangeAwaitsBarrier(), "exchangeCode cannot be held");
    HoldPoint barrier = new HoldPoint();
    Fixture<TClient, TUser, TStore> f = fixture(barrier);
    TStore store = f.services.tokenService();
    AuthorizationCode<TClient, TUser> code = savedCode(f);
    Token<TClient, TUser> first = tokenFor(f, code);
    Token<TClient, TUser> second = tokenFor(f, code);
    Hold hold = barrier.arm();
    CompletableFuture<@Nullable Token<TClient, TUser>> held =
        Races.start(() -> exchange(store, code, first)).result();
    HoldPoint.untilHeld(hold, held, unheld());
    CompletableFuture<@Nullable Token<TClient, TUser>> racing =
        Races.start(() -> exchange(store, code, second)).result();
    HoldPoint.settledWithin(racing, blockedAfter());
    hold.open();
    assertEquals(first.accessToken().expose(), accessOf(HoldPoint.settle(held).value()));
    Outcome<@Nullable Token<TClient, TUser>> lost = HoldPoint.settle(racing);
    assertNull(lost.failure());
    assertNull(lost.value());
    assertEquals(List.of(first.accessToken().expose()), live(store, List.of(first, second)));
  }

  /**
   * Does not hold an exchange of another code behind a held one.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Does not hold an exchange of another code behind a held one"
          + " [contract:code-exchange/does-not-hold-exchange-another]")
  default void aHeldExchangeDoesNotBlockAnotherCode() throws Exception {
    assumeTrue(exchangeAwaitsBarrier(), "exchangeCode cannot be held");
    HoldPoint barrier = new HoldPoint();
    Fixture<TClient, TUser, TStore> f = fixture(barrier);
    TStore store = f.services.tokenService();
    AuthorizationCode<TClient, TUser> code = savedCode(f);
    Token<TClient, TUser> token = tokenFor(f, code);
    AuthorizationCode<TClient, TUser> otherCode = savedCode(f);
    Token<TClient, TUser> otherToken = tokenFor(f, otherCode);
    Hold hold = barrier.arm();
    CompletableFuture<@Nullable Token<TClient, TUser>> held =
        Races.start(() -> exchange(store, code, token)).result();
    HoldPoint.untilHeld(hold, held, unheld());
    CompletableFuture<@Nullable Token<TClient, TUser>> other =
        Races.start(() -> exchange(store, otherCode, otherToken)).result();
    boolean settled = HoldPoint.settledWithin(other, Duration.ofSeconds(5));
    hold.open();
    assertTrue(
        settled,
        "the code lock must be keyed by code, so one login's exchange never waits on another's");
    assertEquals(otherToken.accessToken().expose(), accessOf(HoldPoint.settle(other).value()));
    assertEquals(token.accessToken().expose(), accessOf(HoldPoint.settle(held).value()));
  }

  /**
   * Leaves the code claimable and persists nothing when the token cannot be persisted.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Leaves the code claimable and persists nothing when the token cannot be persisted"
          + " [contract:code-exchange/leaves-code-claimable-persists-nothing]")
  default void aFailedPersistLeavesTheCodeClaimable() throws Exception {
    Fixture<TClient, TUser, TStore> f = fixture(new HoldPoint());
    TStore store = f.services.tokenService();
    AuthorizationCode<TClient, TUser> code = savedCode(f);
    Token<TClient, TUser> valid = tokenFor(f, code);
    Token<TClient, TUser> unpersistable = unpersistable(valid);
    if (unpersistable == null) {
      abort("no unpersistable token (unpersistable() answers null)");
      return;
    }
    Outcome<@Nullable Token<TClient, TUser>> outcome =
        HoldPoint.settle(Races.start(() -> exchange(store, code, unpersistable)).result());
    if (!outcome.failed()) {
      assertNull(outcome.value());
    }
    assertTrue(claimable(f, code), "a failed exchange must not spend its code");
    assertNull(store.getToken(unpersistable.accessToken().expose()));
    Token<TClient, TUser> retry = tokenFor(f, code);
    assertEquals(retry.accessToken().expose(), accessOf(exchange(store, code, retry)));
  }

  /**
   * Rolls the claim back when the insert fails after it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Rolls the claim back when the insert fails after it"
          + " [contract:code-exchange/rolls-claim-back-insert-fails]")
  default void aFailedInsertRollsTheClaimBack() throws Exception {
    assumeTrue(exchangeAwaitsBarrier(), "exchangeCode cannot be held");
    HoldPoint barrier = new HoldPoint();
    Fixture<TClient, TUser, TStore> f = fixture(barrier);
    TStore store = f.services.tokenService();
    AuthorizationCode<TClient, TUser> code = savedCode(f);
    Token<TClient, TUser> token = tokenFor(f, code);
    Hold hold = barrier.arm();
    CompletableFuture<@Nullable Token<TClient, TUser>> exchange =
        Races.start(() -> exchange(store, code, token)).result();
    HoldPoint.untilHeld(hold, exchange, unheld());
    hold.fail(new IllegalStateException("forced insert failure"));
    Outcome<@Nullable Token<TClient, TUser>> outcome = HoldPoint.settle(exchange);
    if (!outcome.failed()) {
      assertNull(outcome.value());
    }
    assertTrue(
        claimable(f, code),
        "the claim and the insert are one step: a failed insert must leave the code claimable");
    assertEquals(List.of(), live(store, List.of(token)));
    Token<TClient, TUser> retry = tokenFor(f, code);
    assertEquals(
        retry.accessToken().expose(),
        accessOf(exchange(store, code, retry)),
        "a failed exchange must release the code");
  }

  private CodeExchangeContractServices<TClient, TUser, TStore> openOrAbort(
      CodeExchangeContractServices<TClient, TUser, TStore> services) throws Exception {
    CodeExchangeContractServices<TClient, TUser, TStore> handle = openHandle(services);
    if (handle == null) {
      abort("no openHandle");
      throw new AssertionError("unreachable");
    }
    return handle;
  }

  private AuthorizationCode<TClient, TUser> codeSavedThroughClosedHandle(
      Fixture<TClient, TUser, TStore> f) throws Exception {
    CodeExchangeContractServices<TClient, TUser, TStore> writer = openOrAbort(f.services);
    try {
      AuthorizationCodeService<TClient, TUser> codes = writer.authorizationCodeService();
      AuthorizationCode<TClient, TUser> code =
          AuthorizationCode.builder(
                  Secret.of(codes.generateCode(client(1), user(1), null)),
                  codes.expiresAt(client(1), user(1), null),
                  client(1),
                  user(1))
              .build();
      codes.save(code);
      return code;
    } finally {
      closeHandle(writer);
    }
  }

  /**
   * Independent handles: exchanges a code saved through one handle after that handle closes.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "independent handles: exchanges a code saved through one handle after that handle closes"
          + " [contract:code-exchange/independent-handles/exchanges-code-after-writer-closes]")
  default void exchangesAcrossHandles() throws Exception {
    Fixture<TClient, TUser, TStore> f = fixture(new HoldPoint());
    AuthorizationCode<TClient, TUser> code = codeSavedThroughClosedHandle(f);
    Token<TClient, TUser> token = tokenFor(f, code);
    CodeExchangeContractServices<TClient, TUser, TStore> reader = openOrAbort(f.services);
    CodeExchangeOutcome<TClient, TUser> outcome;
    try {
      outcome =
          reader
              .tokenService()
              .exchangeCode(code.code().expose(), code, new IssuedToken.Access<>(token));
    } finally {
      closeHandle(reader);
    }
    assertInstanceOf(
        CodeExchangeOutcome.Exchanged.class,
        outcome,
        "a code must outlive the worker connection that saved it");
    assertEquals(
        List.of(token.accessToken().expose()), live(f.services.tokenService(), List.of(token)));
  }

  /**
   * Independent handles: hands a code to exactly one of 8 independent handles exchanging it at
   * once.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "independent handles: hands a code to exactly one of 8 independent handles exchanging it at"
          + " once [contract:code-exchange/independent-handles/hands-code-exactly-n-handles]")
  default void oneRedemptionAcrossHandles() throws Exception {
    Fixture<TClient, TUser, TStore> f = fixture(new HoldPoint());
    AuthorizationCode<TClient, TUser> code = codeSavedThroughClosedHandle(f);
    List<Token<TClient, TUser>> tokens = new ArrayList<>();
    List<CodeExchangeContractServices<TClient, TUser, TStore>> handles = new ArrayList<>();
    List<CodeExchangeOutcome<TClient, TUser>> outcomes;
    try {
      for (int i = 0; i < CONCURRENT_CALLERS; i++) {
        tokens.add(tokenFor(f, code));
        handles.add(openOrAbort(f.services));
      }
      outcomes =
          AuthRequestFixtures.race(
              CONCURRENT_CALLERS,
              i ->
                  handles
                      .get(i)
                      .tokenService()
                      .exchangeCode(
                          code.code().expose(), code, new IssuedToken.Access<>(tokens.get(i))));
    } finally {
      for (CodeExchangeContractServices<TClient, TUser, TStore> handle : handles) {
        closeHandle(handle);
      }
    }
    List<String> winners = new ArrayList<>();
    int claimed = 0;
    for (int i = 0; i < outcomes.size(); i++) {
      if (outcomes.get(i) instanceof CodeExchangeOutcome.Exchanged<TClient, TUser>) {
        winners.add(tokens.get(i).accessToken().expose());
      } else if (outcomes.get(i) instanceof CodeExchangeOutcome.Claimed<TClient, TUser>) {
        claimed++;
      }
    }
    assertEquals(
        1,
        winners.size(),
        "workers with their own connections exchanging one code at once must not each receive a"
            + " token");
    assertEquals(CONCURRENT_CALLERS - 1, claimed);
    assertEquals(winners, live(f.services.tokenService(), tokens));
    assertFalse(claimable(f, code));
  }

  /**
   * Not run across independent handles: a code's survival and single redemption across workers is
   * not covered (no openHandle).
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Not run across independent handles: a code's survival and single redemption across workers"
          + " is not covered (no openHandle)"
          + " [contract:code-exchange/independent-handles-not-covered]")
  default void independentHandlesNotCovered() throws Exception {
    Fixture<TClient, TUser, TStore> f = fixture(new HoldPoint());
    assumeFalse(openHandle(f.services) != null, "openHandle given");
    abort("not run across independent handles: no openHandle");
  }
}
