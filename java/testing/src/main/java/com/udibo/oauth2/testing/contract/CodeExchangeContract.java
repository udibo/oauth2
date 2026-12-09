package com.udibo.oauth2.testing.contract;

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
import com.udibo.oauth2.ClientService;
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
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.testing.contract.HoldPoint.Hold;
import com.udibo.oauth2.testing.contract.HoldPoint.Outcome;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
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
 * @param <C> the application's client type
 * @param <U> the application's user type
 * @param <S> the store type
 */
public interface CodeExchangeContract<
    C extends Client, U extends User, S extends AuthorizationCodeTokenStore<C, U>> {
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
  CodeExchangeContractServices<C, U, S> newServices(CodeExchangeBarriers barriers) throws Exception;

  /**
   * A distinct client for {@code seq}.
   *
   * @param seq the sequence number
   * @return the client
   */
  C client(int seq);

  /**
   * A distinct user for {@code seq}.
   *
   * @param seq the sequence number
   * @return the user
   */
  U user(int seq);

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
  default @Nullable CodeExchangeContractServices<C, U, S> openHandle(
      CodeExchangeContractServices<C, U, S> services) throws Exception {
    return null;
  }

  /**
   * Closes a handle {@link #openHandle} opened. Does nothing by default.
   *
   * @param handle the handle
   * @throws Exception when it cannot be closed
   */
  default void closeHandle(CodeExchangeContractServices<C, U, S> handle) throws Exception {}

  /**
   * A token built from {@code token} that the store cannot persist, for example one whose client's
   * {@code id()} throws when the store reads it. {@code null} by default, which aborts the
   * persistence-failure case as not covered.
   *
   * @param token a valid token
   * @return the unpersistable token, or {@code null}
   */
  default @Nullable Token<C, U> unpersistable(Token<C, U> token) {
    return null;
  }

  /** One case's services, with the verifiers of the codes it saved. */
  private Fixture<C, U, S> fixture(HoldPoint barrier) throws Exception {
    return new Fixture<>(newServices(barrier), barrier);
  }

  private AuthorizationCode<C, U> savedCode(Fixture<C, U, S> f) throws Exception {
    AuthorizationCodeService<C, U> codes = f.services.authorizationCodeService();
    Secret verifier = Pkce.generateCodeVerifier();
    AuthorizationCode<C, U> code =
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

  private Token<C, U> tokenFor(Fixture<C, U, S> f, AuthorizationCode<C, U> code) {
    String verifier = f.verifiers.get(code.code().expose());
    return Token.<C, U>builder(Secret.of(UUID.randomUUID().toString()), client(1))
        .user(user(1))
        .accessTokenExpiresAt(clock().instant().plusSeconds(60))
        .code(code.code())
        .codeVerifierHash(verifier == null ? null : sha256Hex(verifier))
        .build();
  }

  private static String sha256Hex(String value) {
    try {
      return HexFormat.of()
          .formatHex(
              MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Exchanges and answers the saved token, or {@code null} when the code was claimed. */
  private static <C extends Client, U extends User> @Nullable Token<C, U> exchange(
      AuthorizationCodeTokenStore<C, U> store, AuthorizationCode<C, U> code, Token<C, U> token)
      throws Exception {
    CodeExchangeOutcome<C, U> outcome =
        store.exchangeCode(code.code().expose(), code, new IssuedToken.Access<>(token));
    return switch (outcome) {
      case CodeExchangeOutcome.Exchanged<C, U> e -> e.token().token();
      case CodeExchangeOutcome.Claimed<C, U> c -> null;
      case CodeExchangeOutcome.Refused<C, U> r ->
          throw new AssertionError(
              "exchangeCode refused a token the suite expects it to save: "
                  + r.error().description());
    };
  }

  private static <C extends Client, U extends User> List<String> live(
      AuthorizationCodeTokenStore<C, U> store, List<Token<C, U>> tokens) throws Exception {
    List<String> found = new ArrayList<>();
    for (Token<C, U> token : tokens) {
      if (store.getToken(token.accessToken().expose()) != null) {
        found.add(token.accessToken().expose());
      }
    }
    return found;
  }

  private static String accessOf(@Nullable Token<?, ?> token) {
    return token == null ? "none" : token.accessToken().expose();
  }

  private boolean claimable(Fixture<C, U, S> f, AuthorizationCode<C, U> code) throws Exception {
    return f.services.authorizationCodeService().get(code.code().expose()) != null;
  }

  private static String unheld() {
    return "exchangeCode settled without calling barriers.afterClaim(); wire the barrier into"
        + " exchangeCode between its claim and its insert, or, only if exchangeCode never yields"
        + " between them, answer false from exchangeAwaitsBarrier()";
  }

  private AuthorizationCodeGrant<C, U> codeGrant(List<CodeReuseEvent<C>> reuseEvents) {
    return AuthorizationCodeGrant.<C, U>builder()
        .clock(clock())
        .requirePkce(false)
        .onCodeReuse(reuseEvents::add)
        .build();
  }

  private Token<C, U> redeem(
      Fixture<C, U, S> f, AuthorizationCodeGrant<C, U> grant, AuthorizationCode<C, U> code)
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
    AuthorizationCodeGrantServices<C, U> services =
        AuthorizationCodeGrantServices.of(
            noClients(),
            f.services.tokenService(),
            DefaultTokenPolicy.<C, U>builder().clock(clock()).build(),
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

  private ClientService<C, U> noClients() {
    return new ClientService<>() {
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
    };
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
    Fixture<C, U, S> f = fixture(new HoldPoint());
    S store = f.services.tokenService();
    AuthorizationCode<C, U> code = savedCode(f);
    Token<C, U> token = tokenFor(f, code);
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
    Fixture<C, U, S> f = fixture(new HoldPoint());
    S store = f.services.tokenService();
    AuthorizationCode<C, U> code = savedCode(f).toBuilder().resource(resource).build();
    Token<C, U> token = tokenFor(f, code).toBuilder().resource(resource).build();
    Token<C, U> saved = exchange(store, code, token);
    assertEquals(resource, saved == null ? null : saved.resource());
    Token<C, U> readBack = store.getToken(token.accessToken().expose());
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
    Fixture<C, U, S> f = fixture(new HoldPoint());
    S store = f.services.tokenService();
    AuthorizationCode<C, U> code = savedCode(f);
    Token<C, U> token = tokenFor(f, code);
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
    Fixture<C, U, S> f = fixture(new HoldPoint());
    S store = f.services.tokenService();
    AuthorizationCode<C, U> code = savedCode(f);
    Token<C, U> token = tokenFor(f, code);
    exchange(store, code, token);
    assertFalse(
        store.revokeCode(
            code.code().expose(), client(1), sha256Hex(Pkce.generateCodeVerifier().expose())),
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
    Fixture<C, U, S> f = fixture(new HoldPoint());
    S store = f.services.tokenService();
    AuthorizationCodeService<C, U> codes = f.services.authorizationCodeService();
    AuthorizationCode<C, U> claimed = savedCode(f);
    codes.revoke(claimed.code().expose());
    Token<C, U> afterClaim = tokenFor(f, claimed);
    AuthorizationCode<C, U> unknown =
        AuthorizationCode.builder(
                Secret.of(codes.generateCode(client(1), user(1), null)),
                claimed.expiresAt(),
                client(1),
                user(1))
            .build();
    Token<C, U> forUnknown = tokenFor(f, unknown);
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
    Fixture<C, U, S> f = fixture(new HoldPoint());
    S store = f.services.tokenService();
    AuthorizationCode<C, U> presented = savedCode(f);
    AuthorizationCode<C, U> other = savedCode(f);
    Token<C, U> token = tokenFor(f, presented);
    CodeExchangeOutcome<C, U> outcome =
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
    Fixture<C, U, S> f = fixture(new HoldPoint());
    S store = f.services.tokenService();
    AuthorizationCode<C, U> code = savedCode(f);
    List<Token<C, U>> tokens = new ArrayList<>();
    for (int i = 0; i < CONCURRENT_CALLERS; i++) {
      tokens.add(tokenFor(f, code));
    }
    List<@Nullable Token<C, U>> results =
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
    Fixture<C, U, S> f = fixture(new HoldPoint());
    AuthorizationCode<C, U> code = savedCode(f);
    List<CodeReuseEvent<C>> reuse = Collections.synchronizedList(new ArrayList<>());
    AuthorizationCodeGrant<C, U> grant = codeGrant(reuse);
    Token<C, U> issued = redeem(f, grant, code);
    Outcome<Token<C, U>> replay =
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
    Fixture<C, U, S> f = fixture(barrier);
    AuthorizationCode<C, U> code = savedCode(f);
    List<CodeReuseEvent<C>> reuse = Collections.synchronizedList(new ArrayList<>());
    AuthorizationCodeGrant<C, U> grant = codeGrant(reuse);
    List<Outcome<Token<C, U>>> outcomes;
    if (exchangeAwaitsBarrier()) {
      Hold hold = barrier.arm();
      CompletableFuture<Token<C, U>> first = Races.start(() -> redeem(f, grant, code)).result();
      HoldPoint.untilHeld(hold, first, unheld());
      CompletableFuture<Token<C, U>> replay = Races.start(() -> redeem(f, grant, code)).result();
      HoldPoint.settledWithin(replay, blockedAfter());
      hold.open();
      outcomes = List.of(HoldPoint.settle(first), HoldPoint.settle(replay));
    } else {
      CompletableFuture<Token<C, U>> a = Races.start(() -> redeem(f, grant, code)).result();
      CompletableFuture<Token<C, U>> b = Races.start(() -> redeem(f, grant, code)).result();
      outcomes = List.of(HoldPoint.settle(a), HoldPoint.settle(b));
    }
    List<Token<C, U>> issued = new ArrayList<>();
    List<Throwable> refused = new ArrayList<>();
    for (Outcome<Token<C, U>> outcome : outcomes) {
      Throwable failure = outcome.failure();
      Token<C, U> value = outcome.value();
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
    Fixture<C, U, S> f = fixture(barrier);
    S store = f.services.tokenService();
    AuthorizationCode<C, U> code = savedCode(f);
    Token<C, U> first = tokenFor(f, code);
    Token<C, U> second = tokenFor(f, code);
    Hold hold = barrier.arm();
    CompletableFuture<@Nullable Token<C, U>> held =
        Races.start(() -> exchange(store, code, first)).result();
    HoldPoint.untilHeld(hold, held, unheld());
    CompletableFuture<@Nullable Token<C, U>> racing =
        Races.start(() -> exchange(store, code, second)).result();
    HoldPoint.settledWithin(racing, blockedAfter());
    hold.open();
    assertEquals(first.accessToken().expose(), accessOf(HoldPoint.settle(held).value()));
    Outcome<@Nullable Token<C, U>> lost = HoldPoint.settle(racing);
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
    Fixture<C, U, S> f = fixture(barrier);
    S store = f.services.tokenService();
    AuthorizationCode<C, U> code = savedCode(f);
    Token<C, U> token = tokenFor(f, code);
    AuthorizationCode<C, U> otherCode = savedCode(f);
    Token<C, U> otherToken = tokenFor(f, otherCode);
    Hold hold = barrier.arm();
    CompletableFuture<@Nullable Token<C, U>> held =
        Races.start(() -> exchange(store, code, token)).result();
    HoldPoint.untilHeld(hold, held, unheld());
    CompletableFuture<@Nullable Token<C, U>> other =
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
    Fixture<C, U, S> f = fixture(new HoldPoint());
    S store = f.services.tokenService();
    AuthorizationCode<C, U> code = savedCode(f);
    Token<C, U> valid = tokenFor(f, code);
    Token<C, U> unpersistable = unpersistable(valid);
    if (unpersistable == null) {
      abort("no unpersistable token (unpersistable() answers null)");
      return;
    }
    Outcome<@Nullable Token<C, U>> outcome =
        HoldPoint.settle(Races.start(() -> exchange(store, code, unpersistable)).result());
    if (!outcome.failed()) {
      assertNull(outcome.value());
    }
    assertTrue(claimable(f, code), "a failed exchange must not spend its code");
    assertNull(store.getToken(unpersistable.accessToken().expose()));
    Token<C, U> retry = tokenFor(f, code);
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
    Fixture<C, U, S> f = fixture(barrier);
    S store = f.services.tokenService();
    AuthorizationCode<C, U> code = savedCode(f);
    Token<C, U> token = tokenFor(f, code);
    Hold hold = barrier.arm();
    CompletableFuture<@Nullable Token<C, U>> exchange =
        Races.start(() -> exchange(store, code, token)).result();
    HoldPoint.untilHeld(hold, exchange, unheld());
    hold.fail(new IllegalStateException("forced insert failure"));
    Outcome<@Nullable Token<C, U>> outcome = HoldPoint.settle(exchange);
    if (!outcome.failed()) {
      assertNull(outcome.value());
    }
    assertTrue(
        claimable(f, code),
        "the claim and the insert are one step: a failed insert must leave the code claimable");
    assertEquals(List.of(), live(store, List.of(token)));
    Token<C, U> retry = tokenFor(f, code);
    assertEquals(
        retry.accessToken().expose(),
        accessOf(exchange(store, code, retry)),
        "a failed exchange must release the code");
  }

  private CodeExchangeContractServices<C, U, S> openOrAbort(
      CodeExchangeContractServices<C, U, S> services) throws Exception {
    CodeExchangeContractServices<C, U, S> handle = openHandle(services);
    if (handle == null) {
      abort("no openHandle");
      throw new AssertionError("unreachable");
    }
    return handle;
  }

  private AuthorizationCode<C, U> codeSavedThroughClosedHandle(Fixture<C, U, S> f)
      throws Exception {
    CodeExchangeContractServices<C, U, S> writer = openOrAbort(f.services);
    try {
      AuthorizationCodeService<C, U> codes = writer.authorizationCodeService();
      AuthorizationCode<C, U> code =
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
    Fixture<C, U, S> f = fixture(new HoldPoint());
    assumeTrue(openHandle(f.services) != null, "no openHandle");
    AuthorizationCode<C, U> code = codeSavedThroughClosedHandle(f);
    Token<C, U> token = tokenFor(f, code);
    CodeExchangeContractServices<C, U, S> reader = openOrAbort(f.services);
    CodeExchangeOutcome<C, U> outcome;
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
    Fixture<C, U, S> f = fixture(new HoldPoint());
    assumeTrue(openHandle(f.services) != null, "no openHandle");
    AuthorizationCode<C, U> code = codeSavedThroughClosedHandle(f);
    List<Token<C, U>> tokens = new ArrayList<>();
    List<CodeExchangeContractServices<C, U, S>> handles = new ArrayList<>();
    List<CodeExchangeOutcome<C, U>> outcomes;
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
      for (CodeExchangeContractServices<C, U, S> handle : handles) {
        closeHandle(handle);
      }
    }
    List<String> winners = new ArrayList<>();
    int claimed = 0;
    for (int i = 0; i < outcomes.size(); i++) {
      if (outcomes.get(i) instanceof CodeExchangeOutcome.Exchanged<C, U>) {
        winners.add(tokens.get(i).accessToken().expose());
      } else if (outcomes.get(i) instanceof CodeExchangeOutcome.Claimed<C, U>) {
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
    Fixture<C, U, S> f = fixture(new HoldPoint());
    assumeFalse(openHandle(f.services) != null, "openHandle given");
    abort("not run across independent handles: no openHandle");
  }
}
