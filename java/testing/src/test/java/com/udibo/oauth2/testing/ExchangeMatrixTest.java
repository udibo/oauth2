package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.udibo.oauth2.AuthenticatedClient;
import com.udibo.oauth2.AuthorizationCode;
import com.udibo.oauth2.AuthorizationCodeGrant;
import com.udibo.oauth2.AuthorizationCodeGrantServices;
import com.udibo.oauth2.AuthorizationCodeTokenStore;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientAuthenticationMethod;
import com.udibo.oauth2.CodeExchangeOutcome;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.Form;
import com.udibo.oauth2.GenerateAuthorizationCodeRequest;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.Pkce;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenRequest;
import com.udibo.oauth2.TokenRequestBinding;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.User;
import com.udibo.oauth2.http.HttpRequest;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.snakeyaml.engine.v2.api.Load;
import org.snakeyaml.engine.v2.api.LoadSettings;

/**
 * Replays spec/exchange.yaml through the authorization code grant: what the grant does with each
 * outcome of the token store's exchange. DeviceExchangeMatrixTest replays the device code column.
 */
class ExchangeMatrixTest {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  private static final App CLIENT = new App("client-1");
  private static final Person USER = new Person("u1");

  /** The store's error for the rows that answer with it, by outcome. */
  private static final Map<String, Exception> STORE_ERRORS =
      Map.of(
          "refused", OAuth2Exception.of(ErrorCode.Standard.INVALID_SCOPE, "store refused"),
          "refused_server_error",
              OAuth2Exception.of(ErrorCode.Standard.SERVER_ERROR, "store refused at 500"),
          "failed_client_error",
              OAuth2Exception.of(ErrorCode.Standard.INVALID_SCOPE, "store failed at 400"),
          "failed_server_error",
              OAuth2Exception.of(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, "store down"),
          "failed_other", new IllegalStateException("connection lost"));

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> outcomes() throws IOException {
    Path spec =
        Path.of(System.getProperty("udibo.repository.dir", "../..")).resolve("spec/exchange.yaml");
    Map<String, Object> doc =
        (Map<String, Object>)
            new Load(LoadSettings.builder().build()).loadFromString(Files.readString(spec));
    return (List<Map<String, Object>>) doc.get("outcomes");
  }

  /** A store that answers the scripted outcome once, then behaves as the memory store. */
  private static final class Scripted implements AuthorizationCodeTokenStore<App, Person> {
    private final MemoryTokenStore<App, Person> backing;
    private final MemoryAuthorizationCodeService<App, Person> codes;
    private @Nullable String outcome;
    private boolean claimFirst;
    final List<String> revokeCodeCalls = new ArrayList<>();

    Scripted(
        MemoryTokenStore<App, Person> backing, MemoryAuthorizationCodeService<App, Person> codes) {
      this.backing = backing;
      this.codes = codes;
    }

    void script(String outcome, boolean claimFirst) {
      this.outcome = outcome;
      this.claimFirst = claimFirst;
    }

    @Override
    public CodeExchangeOutcome<App, Person> exchangeCode(
        String code,
        AuthorizationCode<App, Person> authorizationCode,
        IssuedToken<App, Person> token)
        throws Exception {
      String scripted = outcome;
      outcome = null;
      if (scripted == null || scripted.equals("exchanged")) {
        return backing.exchangeCode(code, authorizationCode, token);
      }
      if (claimFirst) {
        // A concurrent request won the code before this exchange answered.
        codes.revoke(code);
      }
      Exception error = STORE_ERRORS.get(scripted);
      return switch (scripted) {
        case "claimed" -> new CodeExchangeOutcome.Claimed<>();
        case "refused", "refused_server_error" ->
            new CodeExchangeOutcome.Refused<>((OAuth2Exception) error);
        default -> throw error;
      };
    }

    @Override
    public boolean revokeCode(String code, @Nullable App client, @Nullable String verifierHash) {
      revokeCodeCalls.add(code);
      return backing.revokeCode(code, client, verifierHash);
    }

    @Override
    public @Nullable Token<App, Person> getToken(String accessToken) {
      return backing.getToken(accessToken);
    }

    @Override
    public @Nullable RefreshToken<App, Person> getRefreshToken(String refreshToken) {
      return backing.getRefreshToken(refreshToken);
    }

    @Override
    public @Nullable RefreshToken<App, Person> getRevokedRefreshToken(String refreshToken) {
      return backing.getRevokedRefreshToken(refreshToken);
    }

    @Override
    public Token<App, Person> save(Token<App, Person> token) {
      return backing.save(token);
    }

    @Override
    public RefreshToken<App, Person> saveRefreshToken(RefreshToken<App, Person> token) {
      return backing.saveRefreshToken(token);
    }

    @Override
    public boolean revoke(String value, TokenTypeHint tokenType) {
      return backing.revoke(value, tokenType);
    }

    @Override
    public boolean revokeFamily(String familyId) {
      return backing.revokeFamily(familyId);
    }

    @Override
    public boolean revokeByUser(String userId) {
      return backing.revokeByUser(userId);
    }
  }

  private static final class Run {
    final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
    final MemoryAuthorizationCodeService<App, Person> codes =
        MemoryAuthorizationCodeService.create(clock, Duration.ofMinutes(10));
    final Scripted store = new Scripted(MemoryTokenStore.create(codes, clock), codes);
    final AuthorizationCodeGrant<App, Person> grant =
        AuthorizationCodeGrant.<App, Person>builder().clock(clock).build();
    final AuthorizationCodeGrantServices<App, Person> services;
    final Secret verifier = Pkce.generateCodeVerifier();
    final AuthorizationCode<App, Person> code;

    Run() throws Exception {
      MemoryUserService<Person> users = MemoryUserService.create();
      MemoryClientService<App, Person> clients = MemoryClientService.create(users);
      clients.register(CLIENT);
      services =
          AuthorizationCodeGrantServices.of(
              clients,
              store,
              DefaultTokenPolicy.<App, Person>builder().clock(clock).build(),
              TokenGenerator.opaque(),
              codes);
      code =
          grant.generateAuthorizationCode(
              GenerateAuthorizationCodeRequest.builder(CLIENT, USER)
                  .challenge(Pkce.codeChallenge(verifier), Pkce.S256)
                  .build(),
              services);
    }

    IssuedToken<App, Person> redeem() throws Exception {
      TokenRequest request =
          TokenRequest.of(
              HttpRequest.builder("POST", URI.create("https://as.test/token")).build(),
              Form.of(
                  "grant_type",
                  "authorization_code",
                  "code",
                  code.code().expose(),
                  "client_id",
                  CLIENT.id(),
                  "code_verifier",
                  verifier.expose()));
      return grant.token(
          request,
          services,
          new AuthenticatedClient<>(CLIENT, ClientAuthenticationMethod.NONE),
          TokenRequestBinding.NONE);
    }

    boolean consumed() throws Exception {
      return codes.get(code.code().expose()) == null;
    }
  }

  @SuppressWarnings("unchecked")
  private void replay(Map<String, Object> row, boolean claimFirst) throws Exception {
    String outcome = (String) row.get("outcome");
    Map<String, Object> expected =
        (Map<String, Object>) ((Map<String, Object>) row.get("grants")).get("authorization_code");
    Object replayCheck = expected.get("replay_check");
    Run run = new Run();
    run.store.script(outcome, claimFirst);
    String error = (String) expected.get("error");
    if (error == null) {
      assertNotNull(run.redeem().token());
      assertEquals(true, run.consumed(), "the store claimed the code");
      assertEquals(List.of(), run.store.revokeCodeCalls);
      return;
    }
    Exception thrown = assertThrows(Exception.class, run::redeem);
    if (error.equals("store")) {
      assertSame(STORE_ERRORS.get(outcome), thrown, "the grant answers with the store's error");
    } else {
      assertEquals(error, OAuth2Exception.from(thrown).code().value());
    }
    Object description = expected.get("description");
    if (description != null) {
      assertEquals(description, ((OAuth2Exception) thrown).description());
    }
    boolean consume = (Boolean) expected.get("consume");
    boolean revoked = !run.store.revokeCodeCalls.isEmpty();
    if (claimFirst) {
      assertEquals(
          "lost_consume".equals(replayCheck) || Boolean.TRUE.equals(replayCheck),
          revoked,
          "a lost consume is a replay");
      return;
    }
    assertEquals(consume, run.consumed(), "consume");
    assertEquals(Boolean.TRUE.equals(replayCheck), revoked, "replay_check");
    if (!consume && !outcome.equals("claimed")) {
      // The store committed nothing, so a retry with the same code succeeds once it recovers.
      assertNotNull(run.redeem().token());
      assertEquals(true, run.consumed());
    }
  }

  /** spec/exchange.yaml, authorization_code column. */
  @TestFactory
  Stream<DynamicTest> authorizationCodeGrantFollowsTheExchangeMatrix() throws IOException {
    return outcomes().stream()
        .flatMap(row -> {
          String outcome = (String) row.get("outcome");
          Stream<DynamicTest> plain =
              Stream.of(DynamicTest.dynamicTest(outcome, () -> replay(row, false)));
          Object replayCheck =
              ((Map<?, ?>) ((Map<?, ?>) row.get("grants")).get("authorization_code"))
                  .get("replay_check");
          return "lost_consume".equals(replayCheck)
              ? Stream.concat(
                  plain,
                  Stream.of(
                      DynamicTest.dynamicTest(
                          outcome + " after a concurrent claim", () -> replay(row, true))))
              : plain;
        });
  }

  /** The matrix names every outcome the Java store answer and failures can produce. */
  @TestFactory
  Stream<DynamicTest> everyScriptedOutcomeIsAMatrixRow() throws IOException {
    List<String> rows = outcomes().stream().map(r -> (String) r.get("outcome")).toList();
    return Stream.concat(Stream.of("exchanged", "claimed"), STORE_ERRORS.keySet().stream())
        .map(o -> DynamicTest.dynamicTest(o, () -> assertNull(rows.contains(o) ? null : o)));
  }
}
