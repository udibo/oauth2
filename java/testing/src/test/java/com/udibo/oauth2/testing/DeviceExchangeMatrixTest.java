package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.udibo.oauth2.AuthenticatedClient;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientAuthenticationMethod;
import com.udibo.oauth2.CodeExchangeOutcome;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.DeviceAuthorization;
import com.udibo.oauth2.DeviceAuthorizationGrant;
import com.udibo.oauth2.DeviceAuthorizationGrantServices;
import com.udibo.oauth2.DeviceAuthorizationKey;
import com.udibo.oauth2.DeviceCodeTokenStore;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.Form;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.RefreshToken;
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
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.snakeyaml.engine.v2.api.Load;
import org.snakeyaml.engine.v2.api.LoadSettings;

/**
 * Replays spec/exchange.yaml through the device code grant: what the grant does with each outcome
 * of the token store's exchangeDeviceCode.
 */
class DeviceExchangeMatrixTest {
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
  private static final class Scripted implements DeviceCodeTokenStore<App, Person> {
    private final MemoryTokenStore<App, Person> backing;
    private @Nullable String outcome;

    Scripted(MemoryTokenStore<App, Person> backing) {
      this.backing = backing;
    }

    @Override
    public CodeExchangeOutcome<App, Person> exchangeDeviceCode(
        String deviceCode,
        DeviceAuthorization<App, Person> authorization,
        IssuedToken<App, Person> token)
        throws Exception {
      String scripted = outcome;
      outcome = null;
      if (scripted == null || scripted.equals("exchanged")) {
        return backing.exchangeDeviceCode(deviceCode, authorization, token);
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
    final MemoryDeviceAuthorizationService<App, Person> devices =
        MemoryDeviceAuthorizationService.create(
            clock, Duration.ofMinutes(30), Duration.ofSeconds(5));
    final Scripted store =
        new Scripted(
            MemoryTokenStore.create(MemoryAuthorizationCodeService.create(), devices, clock));
    final DeviceAuthorizationGrant<App, Person> grant =
        DeviceAuthorizationGrant.<App, Person>builder().clock(clock).build();
    final DeviceAuthorizationGrantServices<App, Person> services;
    final DeviceAuthorization<App, Person> authorization;

    Run() throws Exception {
      MemoryUserService<Person> users = MemoryUserService.create();
      MemoryClientService<App, Person> clients = MemoryClientService.create(users);
      clients.register(CLIENT);
      services =
          DeviceAuthorizationGrantServices.of(
              clients,
              store,
              DefaultTokenPolicy.<App, Person>builder().clock(clock).build(),
              TokenGenerator.opaque(),
              devices);
      authorization = grant.initiateDeviceAuthorization(CLIENT, devices, null);
      devices.approve(DeviceAuthorizationKey.of(authorization), USER, null);
    }

    IssuedToken<App, Person> poll() throws Exception {
      return grant.token(
          TokenRequest.of(
              HttpRequest.builder("POST", URI.create("https://as.test/token")).build(),
              Form.of(
                  "grant_type",
                  DeviceAuthorizationGrant.GRANT_TYPE,
                  "device_code",
                  authorization.deviceCode().expose())),
          services,
          new AuthenticatedClient<>(CLIENT, ClientAuthenticationMethod.NONE),
          TokenRequestBinding.NONE);
    }

    boolean consumed() throws Exception {
      return devices.getByDeviceCode(authorization.deviceCode().expose()) == null;
    }
  }

  @SuppressWarnings("unchecked")
  private void replay(Map<String, Object> row) throws Exception {
    String outcome = (String) row.get("outcome");
    Map<String, Object> expected =
        (Map<String, Object>) ((Map<String, Object>) row.get("grants")).get("device_code");
    Run run = new Run();
    run.store.outcome = outcome;
    String error = (String) expected.get("error");
    if (error == null) {
      assertNotNull(run.poll().token());
      assertEquals(true, run.consumed(), "the store claimed the device code");
      return;
    }
    Exception thrown = assertThrows(Exception.class, run::poll);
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
    assertEquals(consume, run.consumed(), "consume");
    if (!consume && !outcome.equals("claimed")) {
      // A failed exchange counts as a poll: the retry waits out the interval, then succeeds.
      OAuth2Exception early = assertThrows(OAuth2Exception.class, run::poll);
      assertEquals(ErrorCode.Standard.SLOW_DOWN, early.code());
      run.clock.advance(Duration.ofSeconds(10));
      assertNotNull(run.poll().token());
      assertEquals(true, run.consumed());
    }
  }

  /** spec/exchange.yaml, device_code column. */
  @TestFactory
  Stream<DynamicTest> deviceCodeGrantFollowsTheExchangeMatrix() throws IOException {
    return outcomes().stream()
        .map(row -> DynamicTest.dynamicTest((String) row.get("outcome"), () -> replay(row)));
  }
}
