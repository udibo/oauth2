package com.udibo.oauth2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AccessTokenFormat;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.SigningAlgorithm;
import com.udibo.oauth2.SigningKey;
import com.udibo.oauth2.cli.IdpConfig.DevClient;
import com.udibo.oauth2.cli.IdpConfig.DevUser;
import com.udibo.oauth2.internal.Json;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class IdpConfigTest {
  private static IdpConfig parse(String json) throws CommandException {
    return IdpConfig.parse(Json.parse(json));
  }

  private static String failure(String json) {
    return assertThrows(CommandException.class, () -> parse(json)).getMessage();
  }

  @Test
  void fillsEveryDefault() throws CommandException {
    IdpConfig config = parse("{}");
    assertNull(config.issuer);
    assertEquals("127.0.0.1", config.hostname);
    assertEquals("auto", config.consent);
    assertTrue(config.requirePkce);
    assertEquals(1, config.users.size());
    assertEquals(2, config.clients.size());
    assertEquals(false, config.grants.get("password"));
    assertTrue(config.toString().startsWith("IdpConfig[hostname=127.0.0.1"));
  }

  @Test
  void defaultsAUsersIdToItsUsernameAndHidesItsPassword() throws CommandException {
    DevUser user =
        parse("{\"users\": [{\"username\": \"bob\", \"password\": \"hunter2\"}]}").users.get(0);
    assertEquals("bob", user.id());
    assertEquals(Map.of(), user.claims());
    assertEquals("bob", user.username().orElseThrow());
    assertEquals(Map.of("preferred_username", "bob"), user.profile());
    assertFalse(user.toString().contains("hunter2"));
  }

  @Test
  void keepsDeclaredUsersClientsAndScopes() throws CommandException {
    IdpConfig config =
        parse(
            "{\"issuer\": \"https://idp.test\", \"hostname\": \"localhost\", \"port\": 9000,"
                + " \"consent\": \"prompt\", \"requirePKCE\": false, \"accessTokenLifetime\": 60,"
                + " \"scopesSupported\": [\"openid\", \"orders:read\"],"
                + " \"grants\": {\"password\": true, \"client_credentials\": false},"
                + " \"users\": [{\"id\": \"u1\", \"username\": \"a\", \"password\": \"p\","
                + " \"claims\": {\"email\": \"a@x\"}}],"
                + " \"clients\": [{\"id\": \"web\", \"secret\": \"s\", \"ownerUserId\": \"u1\","
                + " \"redirectUris\": [\"http://localhost:4000/cb\"],"
                + " \"postLogoutRedirectUris\": [\"http://localhost:4000/out\", \"http://localhost:4000/cb\"],"
                + " \"grants\": [\"authorization_code\"]}]}");
    assertEquals("https://idp.test", config.issuer);
    assertEquals(9000, config.port);
    assertEquals("prompt", config.consent);
    assertFalse(config.requirePkce);
    assertEquals(60, config.accessTokenLifetime);
    assertEquals(List.of("openid", "orders:read"), config.scopesSupported);
    assertEquals(true, config.grants.get("password"));
    assertEquals(false, config.grants.get("client_credentials"));
    DevClient client = config.clients.get(0);
    assertEquals(Set.of(GrantType.Standard.AUTHORIZATION_CODE), client.grants());
    assertEquals(
        List.of("http://localhost:4000/out", "http://localhost:4000/cb"),
        client.postLogoutRedirectUris());
    assertEquals(AccessTokenFormat.OPAQUE, client.accessTokenFormat());
    assertNull(client.jwtAudience());
    assertFalse(client.toString().contains("\"s\""));
    assertTrue(client.toString().contains("confidential"));
  }

  @Test
  void rejectsUnknownAndMistypedFieldsByPath() {
    assertTrue(failure("{\"prot\": 1}").startsWith("config.prot is not a known option"));
    assertEquals("config must be an object", failure("[]"));
    assertEquals("config.issuer must be a non-empty string", failure("{\"issuer\": \"\"}"));
    assertEquals("config.port must be an integer >= 0", failure("{\"port\": 70000}"));
    assertEquals("config.port must be an integer >= 0", failure("{\"port\": 1.5}"));
    assertEquals("config.consent must be \"auto\" or \"prompt\"", failure("{\"consent\": \"x\"}"));
    assertEquals("config.requirePKCE must be true or false", failure("{\"requirePKCE\": 1}"));
    assertEquals(
        "config.accessTokenLifetime must be an integer >= 1",
        failure("{\"accessTokenLifetime\": 0}"));
    assertEquals("config.users must be an array", failure("{\"users\": {}}"));
    assertEquals("config.clients must be an array", failure("{\"clients\": 1}"));
    assertEquals("users[0] must be an object", failure("{\"users\": [1]}"));
    assertEquals(
        "users[0].password must be a non-empty string",
        failure("{\"users\": [{\"username\": \"a\"}]}"));
    assertEquals(
        "users[0].claims must be an object",
        failure("{\"users\": [{\"username\": \"a\", \"password\": \"p\", \"claims\": 1}]}"));
    assertTrue(
        failure("{\"users\": [{\"username\": \"a\", \"password\": \"p\", \"x\": 1}]}")
            .startsWith("users[0].x is not a known option"));
    assertEquals("config.grants must be an object", failure("{\"grants\": []}"));
    assertEquals(
        "config.grants.password must be true or false", failure("{\"grants\": {\"password\": 1}}"));
    assertTrue(failure("{\"grants\": {\"implicit\": true}}").startsWith("config.grants.implicit"));
    assertEquals(
        "config.scopesSupported must be an array of strings",
        failure("{\"scopesSupported\": \"openid\"}"));
    assertEquals(
        "config.scopesSupported[1] must be a non-empty string",
        failure("{\"scopesSupported\": [\"openid\", 2]}"));
  }

  @Test
  void requiresARedirectUriForAnAuthorizationCodeClient() {
    assertEquals(
        "clients[0].redirectUris must list at least one URI for a client using the"
            + " authorization_code grant",
        failure("{\"clients\": [{\"id\": \"web\", \"grants\": [\"authorization_code\"]}]}"));
  }

  @Test
  void rejectsDuplicateUserAndClientIds() {
    assertEquals(
        "users contains more than one user with id \"a\"",
        failure(
            "{\"users\": [{\"username\": \"a\", \"password\": \"p\"},"
                + " {\"username\": \"a\", \"password\": \"q\"}]}"));
    assertEquals(
        "clients contains more than one client with id \"web\"",
        failure(
            "{\"clients\": [{\"id\": \"web\", \"grants\": [\"client_credentials\"]},"
                + " {\"id\": \"web\", \"grants\": [\"client_credentials\"]}]}"));
  }

  @Test
  void handlesJwtAccessTokensAndTheirAudience() throws CommandException {
    IdpConfig config =
        parse(
            "{\"clients\": [{\"id\": \"a\", \"grants\": [\"client_credentials\"],"
                + " \"accessTokenFormat\": \"jwt\"}, {\"id\": \"b\", \"grants\":"
                + " [\"client_credentials\"], \"accessTokenFormat\": \"jwt\", \"audience\":"
                + " \"https://api.test\", \"accessTokenSignedResponseAlg\": \"RS256\"},"
                + " {\"id\": \"c\", \"grants\": [\"client_credentials\"], \"accessTokenFormat\":"
                + " \"opaque\"}]}");
    assertEquals("a", config.clients.get(0).jwtAudience());
    assertEquals(AccessTokenFormat.JWT, config.clients.get(0).accessTokenFormat());
    assertEquals("https://api.test", config.clients.get(1).jwtAudience());
    assertEquals(SigningAlgorithm.RS256, config.clients.get(1).accessTokenSignedResponseAlg());
    assertNull(config.clients.get(1).idTokenSignedResponseAlg());
    assertNull(config.clients.get(2).jwtAudience());
    for (String format : List.of("\"JWT\"", "\"at+jwt\"", "true", "1")) {
      assertEquals(
          "clients[0].accessTokenFormat must be \"opaque\" or \"jwt\"",
          failure(
              "{\"clients\": [{\"id\": \"a\", \"grants\": [\"client_credentials\"],"
                  + " \"accessTokenFormat\": "
                  + format
                  + "}]}"));
    }
    assertTrue(
        failure(
                "{\"clients\": [{\"id\": \"a\", \"grants\": [\"client_credentials\"],"
                    + " \"audience\": \"x\"}]}")
            .startsWith("clients[0].audience only applies with"));
    assertTrue(
        failure(
                "{\"clients\": [{\"id\": \"a\", \"grants\": [\"client_credentials\"],"
                    + " \"accessTokenSignedResponseAlg\": \"RS256\"}]}")
            .startsWith("clients[0].accessTokenSignedResponseAlg only applies with"));
  }

  @Test
  void validatesSigningAlgorithmsAndPinnedKeys() throws CommandException {
    IdpConfig config =
        parse(
            "{\"signingAlgorithms\": [\"ES256\", \"RS256\"], \"clients\": [{\"id\": \"rp\","
                + " \"redirectUris\": [\"https://rp.test/cb\"], \"idTokenSignedResponseAlg\":"
                + " \"RS256\"}]}");
    assertEquals(List.of(SigningAlgorithm.ES256, SigningAlgorithm.RS256), config.signingAlgorithms);
    assertEquals(SigningAlgorithm.RS256, config.clients.get(0).idTokenSignedResponseAlg());
    assertTrue(
        failure("{\"signingAlgorithms\": [\"ES256\", \"HS256\"]}")
            .startsWith("config.signingAlgorithms[1] must be one of"));
    assertEquals(
        "config.signingAlgorithms must not repeat an algorithm",
        failure("{\"signingAlgorithms\": [\"RS256\", \"RS256\"]}"));
    assertEquals(
        "config.signingAlgorithms must be a non-empty array",
        failure("{\"signingAlgorithms\": []}"));
    assertTrue(
        failure(
                "{\"signingKey\": {\"kty\": \"EC\", \"d\": \"x\"}, \"signingAlgorithms\": [\"ES256\"]}")
            .startsWith("config.signingAlgorithms cannot be combined"));
    assertEquals(
        "config.signingKey.d must be a non-empty string",
        failure("{\"signingKey\": {\"kty\": \"EC\"}}"));
    assertEquals("config.signingKey must list at least one key", failure("{\"signingKey\": []}"));
    assertEquals(
        "config.signingKey[0].kty must be a non-empty string", failure("{\"signingKey\": [{}]}"));

    String jwk = SigningKey.generate(SigningAlgorithm.ES256).exportJwk().expose();
    IdpConfig pinned = parse("{\"signingKey\": [" + jwk + "]}");
    assertTrue(pinned.signingKey instanceof List<?>);
    IdpConfig single = parse("{\"signingKey\": {\"kty\": \"AKP\", \"priv\": \"x\"}}");
    assertTrue(single.signingKey instanceof Map<?, ?>);
  }

  @Test
  void readsAConfigFileAndNamesItInFailures(@TempDir Path dir) throws Exception {
    Path good = dir.resolve("idp.json");
    Files.writeString(good, "{\"port\": 4100}", StandardCharsets.UTF_8);
    assertEquals(4100, IdpConfig.load(good.toString()).port);

    Path malformed = dir.resolve("bad.json");
    Files.writeString(malformed, "{", StandardCharsets.UTF_8);
    String message =
        assertThrows(CommandException.class, () -> IdpConfig.load(malformed.toString()))
            .getMessage();
    assertTrue(message.startsWith(malformed + " is not valid JSON"), message);

    Path invalid = dir.resolve("invalid.json");
    Files.writeString(invalid, "{\"port\": -1}", StandardCharsets.UTF_8);
    assertEquals(
        invalid + ": config.port must be an integer >= 0",
        assertThrows(CommandException.class, () -> IdpConfig.load(invalid.toString()))
            .getMessage());

    assertEquals(
        "cannot read config /nonexistent/idp.json: ENOENT",
        assertThrows(CommandException.class, () -> IdpConfig.load("/nonexistent/idp.json"))
            .getMessage());
  }

  @Test
  void derivesTheAllowedCorsOrigins() throws CommandException {
    IdpConfig config =
        parse(
            "{\"clients\": [{\"id\": \"web\", \"redirectUris\":"
                + " [\"http://localhost:3000/callback\", \"https://App.Test:443/cb\"],"
                + " \"postLogoutRedirectUris\": [\"http://localhost:3001/signed-out\"]},"
                + " {\"id\": \"native\", \"redirectUris\": [\"com.example.app:/callback\"]}],"
                + " \"corsOrigins\": [\"http://localhost:4200\"]}");
    assertEquals(
        Set.of(
            "http://localhost:3000",
            "https://app.test",
            "http://localhost:3001",
            "http://localhost:4200"),
        config.corsOriginSet());
    for (String entry :
        List.of("http://ok.test/", "*", "https://*.test", "ftp://x.test", "http://user@x.test")) {
      assertTrue(
          failure("{\"corsOrigins\": [\"http://ok.test\", \"" + entry + "\"]}")
              .startsWith("config.corsOrigins[1] must be an http(s) origin"),
          entry);
    }
    config.corsOrigins = List.of("http://a.test", "http://b.test/path");
    config.clients = List.of();
    assertEquals(Set.of("http://a.test"), config.corsOriginSet());
    assertNull(IdpConfig.webOrigin("::not a uri"));
    assertNull(IdpConfig.webOrigin("mailto:a@b"));
    assertEquals("http://x.test", IdpConfig.webOrigin("http://x.test:80/a"));
    assertEquals("http://x.test:8080", IdpConfig.webOrigin("http://x.test:8080/a"));
  }
}
