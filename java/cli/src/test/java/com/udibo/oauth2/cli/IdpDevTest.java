package com.udibo.oauth2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.SigningAlgorithm;
import com.udibo.oauth2.SigningKey;
import com.udibo.oauth2.internal.Json;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class IdpDevTest {
  private record Started(IdpDev.Running running, String stdout, String stderr) {}

  private static Started start(Map<String, String> env, String... args) throws CommandException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    ByteArrayOutputStream err = new ByteArrayOutputStream();
    IdpDev.Running running =
        IdpDev.start(
            List.of(args),
            new PrintStream(out, true, StandardCharsets.UTF_8),
            new PrintStream(err, true, StandardCharsets.UTF_8),
            Clock.systemUTC(),
            env);
    return new Started(
        running, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
  }

  private static String failure(Map<String, String> env, String... args) {
    return assertThrows(CommandException.class, () -> start(env, args)).getMessage();
  }

  private static HttpResponse<String> send(HttpRequest request) throws Exception {
    try (HttpClient client = HttpClient.newHttpClient()) {
      return client.send(request, HttpResponse.BodyHandlers.ofString());
    }
  }

  @Test
  void parsesItsOptions() throws CommandException {
    IdpDev.Options options =
        IdpDev.parse(
            List.of(
                "--config=a.json",
                "--port",
                "0",
                "--hostname",
                "localhost",
                "--issuer=https://idp.test",
                "--admin-token",
                "t",
                "--unsafe-remote-access"));
    assertEquals("a.json", options.configPath);
    assertEquals(0, options.port);
    assertEquals("localhost", options.hostname);
    assertEquals("https://idp.test", options.issuer);
    assertEquals("t", options.adminToken);
    assertTrue(options.allowRemoteAccess);
    assertFalse(IdpDev.parse(List.of()).allowRemoteAccess);
  }

  @Test
  void refusesBadOptions() {
    Map<String, String> env = Map.of();
    assertEquals(
        "unknown option --nope (expected one of: --config, --port, --hostname, --issuer,"
            + " --admin-token, --unsafe-remote-access)",
        failure(env, "--nope"));
    assertTrue(failure(env, "--unsafe-remote-access=yes").startsWith("unknown option"));
    assertEquals("--port requires a value", failure(env, "--port"));
    assertEquals("--port requires a value", failure(env, "--port="));
    assertEquals(
        "--config requires a value, got the option --port", failure(env, "--config", "--port"));
    for (String port : List.of("x", "-1", "65536", "1.5")) {
      assertEquals("--port must be an integer between 0 and 65535", failure(env, "--port", port));
    }
  }

  @Test
  void recognizesLoopbackBindAddresses() {
    for (String host : List.of("localhost", "127.0.0.1", "127.1.2.3", "::1", "[::1]")) {
      assertTrue(IdpDev.isLoopbackHostname(host), host);
    }
    for (String host : List.of("0.0.0.0", "127.example.com", "10.0.0.1", "::")) {
      assertFalse(IdpDev.isLoopbackHostname(host), host);
    }
  }

  private static InetAddress address(String literal) throws Exception {
    return InetAddress.getAllByName(literal)[0];
  }

  @Test
  void printsAddressesTheWayNodeDoes() throws Exception {
    assertEquals("::1", IdpDev.addressText(address("::1")));
    assertEquals("::", IdpDev.addressText(address("::")));
    assertEquals("fe80::1", IdpDev.addressText(address("fe80:0:0:0:0:0:0:1")));
    assertEquals("1:0:2::3", IdpDev.addressText(address("1:0:2:0:0:0:0:3")));
    assertEquals("1:2:3:4:5:6:7:8", IdpDev.addressText(address("1:2:3:4:5:6:7:8")));
    assertEquals("127.0.0.1", IdpDev.addressText(address("127.0.0.1")));
  }

  @Test
  void answersTheHostsItServes() throws CommandException {
    assertEquals(
        Set.of("127.0.0.1:80", "idp.test", "idp.test:443"),
        IdpDev.servedHosts("https://idp.test", List.of("127.0.0.1"), 80));
    assertEquals(
        Set.of("[::1]:4000", "localhost:4000"),
        IdpDev.servedHosts("http://localhost:4000", List.of("::1"), 4000));
    assertEquals(
        Set.of("[::1]:4000", "localhost", "localhost:80"),
        IdpDev.servedHosts("http://localhost", List.of("[::1]"), 4000));
    assertThrows(CommandException.class, () -> IdpDev.servedHosts("not a url", List.of(), 1));
    assertThrows(CommandException.class, () -> IdpDev.servedHosts("urn:x", List.of(), 1));
  }

  @Test
  void servesTheDemoConfigOnLoopbackAndPrintsItsBanner() throws Exception {
    Started started = start(Map.of(), "--port", "0");
    IdpDev.Running idp = started.running();
    try {
      assertTrue(idp.url.startsWith("http://127.0.0.1:"));
      assertEquals(idp.url, idp.issuer);
      String banner = started.stdout();
      assertTrue(banner.startsWith("@udibo/oauth2 development identity provider\n"));
      assertTrue(banner.contains("Listening on " + idp.url + "\n"));
      assertTrue(banner.contains("Reachable from: this machine only (loopback)"));
      assertTrue(banner.contains("(derived from the bind address; pin it with --issuer)"));
      assertTrue(
          banner.contains(
              "ID token algorithms: ES256, RS256 (default ES256, client option"
                  + " idTokenSignedResponseAlg)"));
      assertTrue(banner.contains("Admin token: " + idp.adminToken.expose() + "\n"));
      assertTrue(banner.contains("  Set IDP_ADMIN_TOKEN to choose it yourself."));
      assertTrue(banner.contains("alice@example.com  password: password  sub: user-alice"));
      assertTrue(banner.contains("dev-client  secret: dev-secret"));
      assertTrue(banner.contains("dev-public-client  public client"));
      assertTrue(started.stderr().contains("No IDP_SIGNING_KEY and no \"signingKey\""));
      assertFalse(started.stderr().contains("WARNING"));

      HttpResponse<String> discovery =
          send(
              HttpRequest.newBuilder(URI.create(idp.url + "/.well-known/openid-configuration"))
                  .build());
      assertEquals(200, discovery.statusCode());
      assertEquals(
          idp.issuer,
          Json.parseObject(discovery.body().getBytes(StandardCharsets.UTF_8)).get("issuer"));

      HttpResponse<String> head =
          send(
              HttpRequest.newBuilder(URI.create(idp.url + "/"))
                  .method("HEAD", HttpRequest.BodyPublishers.noBody())
                  .build());
      assertEquals(200, head.statusCode());
      assertEquals("", head.body());

      HttpResponse<String> tooLarge =
          send(
              HttpRequest.newBuilder(URI.create(idp.url + "/login"))
                  .header("content-type", "application/x-www-form-urlencoded")
                  .POST(HttpRequest.BodyPublishers.ofString("a=" + "x".repeat(70_000)))
                  .build());
      assertEquals(413, tooLarge.statusCode());

      HttpResponse<String> token =
          send(
              HttpRequest.newBuilder(URI.create(idp.url + "/__admin/tokens"))
                  .header("content-type", "application/json")
                  .header("x-admin-token", idp.adminToken.expose())
                  .POST(
                      HttpRequest.BodyPublishers.ofString(
                          "{\"clientId\": \"dev-client\", \"username\": \"alice@example.com\"}"))
                  .build());
      assertEquals(200, token.statusCode(), token.body());
    } finally {
      idp.stop();
      idp.stop();
      idp.awaitStop();
    }
  }

  @Test
  void takesTheAdminTokenAndSigningKeyFromTheEnvironment(@TempDir Path dir) throws Exception {
    SigningKey key = SigningKey.generate(SigningAlgorithm.ES256);
    Started fromEnv =
        start(
            Map.of(
                "IDP_ADMIN_TOKEN",
                "from-the-environment-0000",
                "IDP_SIGNING_KEY",
                key.exportJwk().expose()),
            "--port=0",
            "--issuer",
            "http://localhost:4999");
    fromEnv.running().stop();
    assertTrue(fromEnv.stdout().contains("Admin token: from IDP_ADMIN_TOKEN (not printed)"));
    assertFalse(fromEnv.stdout().contains("from-the-environment-0000"));
    assertTrue(
        fromEnv
            .stdout()
            .contains("Signing key: loaded from IDP_SIGNING_KEY (kid " + key.kid() + ")"));
    assertTrue(fromEnv.stdout().contains("Issuer: http://localhost:4999\n"));
    assertEquals("", fromEnv.stderr());

    Path config = dir.resolve("idp.json");
    SigningKey rsa = SigningKey.generate(SigningAlgorithm.RS256);
    Files.writeString(
        config,
        "{\"consent\": \"prompt\", \"requirePKCE\": false, \"signingKey\": ["
            + key.exportJwk().expose()
            + ", "
            + rsa.exportJwk().expose()
            + "], \"users\": [], \"clients\": [], \"port\": 0}",
        StandardCharsets.UTF_8);
    Started fromFile =
        start(
            Map.of("IDP_ADMIN_TOKEN", ""),
            "--config",
            config.toString(),
            "--admin-token",
            "flag-token-0123456789");
    fromFile.running().stop();
    String banner = fromFile.stdout();
    assertTrue(banner.contains("Signing keys: loaded from the config file (ES256 kid "));
    assertTrue(banner.contains("RS256 kid " + rsa.kid()));
    assertTrue(banner.contains("Consent: prompted"));
    assertTrue(banner.contains("PKCE: optional only for confidential OpenID Connect clients"));
    assertTrue(banner.contains("Admin token: from --admin-token (not printed)"));
    assertTrue(banner.contains("Users:\n  (none)"));
    assertTrue(banner.contains("Clients:\n  (none)"));

    Path secrets = dir.resolve("secrets.json");
    Files.writeString(
        secrets,
        "{\"port\": 0, \"users\": [{\"username\": \"u\", \"password\": \"hidden-pw\"}],"
            + " \"clients\": [{\"id\": \"c\", \"secret\": \"hidden-secret\", \"grants\":"
            + " [\"client_credentials\"], \"accessTokenFormat\": \"jwt\"}]}",
        StandardCharsets.UTF_8);
    Started hidden = start(Map.of(), "--config", secrets.toString());
    hidden.running().stop();
    assertFalse(hidden.stdout().contains("hidden-pw"));
    assertFalse(hidden.stdout().contains("hidden-secret"));
    assertTrue(hidden.stdout().contains("password: (in the config file, not printed)"));
    assertTrue(hidden.stdout().contains("access tokens: jwt, audience c"));
    assertTrue(hidden.stdout().contains("redirect URIs: (none)"));
  }

  @Test
  void generatesAKeyPerConfiguredAlgorithm(@TempDir Path dir) throws Exception {
    Path config = dir.resolve("idp.json");
    Files.writeString(
        config,
        "{\"port\": 0, \"signingAlgorithms\": [\"ES256\", \"RS256\"]}",
        StandardCharsets.UTF_8);
    Started started = start(Map.of(), "--config", config.toString());
    started.running().stop();
    assertTrue(started.stdout().contains("Signing keys: generated (ES256 kid "));
  }

  @Test
  void refusesBadKeysAndTokens() {
    assertEquals(
        "IDP_SIGNING_KEY is not valid JSON",
        failure(Map.of("IDP_SIGNING_KEY", "{"), "--port", "0"));
    assertEquals(
        "IDP_SIGNING_KEY must hold a JWK object or an array of them",
        failure(Map.of("IDP_SIGNING_KEY", "[1]"), "--port", "0"));
    assertEquals(
        "IDP_SIGNING_KEY holds no keys", failure(Map.of("IDP_SIGNING_KEY", "[]"), "--port", "0"));
    assertTrue(
        failure(Map.of("IDP_SIGNING_KEY", "{\"kty\": \"EC\"}"), "--port", "0")
            .startsWith("IDP_SIGNING_KEY holds an unusable key"));
    assertEquals(
        "the admin token must be at least 16 characters",
        failure(Map.of(), "--port", "0", "--admin-token", "short"));
    assertEquals(
        "the admin token must be at least 16 characters",
        failure(Map.of("IDP_ADMIN_TOKEN", "short"), "--port", "0"));
    assertTrue(
        failure(Map.of(), "--port", "0", "--issuer", "not a url")
            .startsWith("the issuer \"not a url\" is not a URL"));
  }

  @Test
  void refusesANonLoopbackBindWithoutTheOptIn() throws Exception {
    assertTrue(
        failure(Map.of(), "--hostname", "0.0.0.0", "--port", "0")
            .startsWith("refusing to bind 0.0.0.0: a non-loopback address exposes the admin"));
    assertEquals(
        "cannot resolve the hostname \"no-such-host.invalid\"",
        failure(Map.of(), "--hostname", "no-such-host.invalid", "--unsafe-remote-access"));

    Started wildcard =
        start(Map.of(), "--hostname", "0.0.0.0", "--port", "0", "--unsafe-remote-access");
    IdpDev.Running running = wildcard.running();
    try {
      assertEquals("http://localhost:" + running.port, running.issuer);
      assertTrue(wildcard.stdout().contains("ANY HOST THAT CAN REACH 0.0.0.0:" + running.port));
      assertTrue(wildcard.stderr().contains("WARNING: bound to 0.0.0.0, which is not loopback."));
      HttpResponse<String> page =
          send(
              HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + running.port + "/login"))
                  .build());
      assertFalse(page.body().contains("Sign in as"));
    } finally {
      running.stop();
    }
  }

  @Test
  void refusesAPortInUse() throws Exception {
    Started first = start(Map.of(), "--port", "0");
    try {
      String message = failure(Map.of(), "--port", String.valueOf(first.running().port));
      assertTrue(message.startsWith("cannot listen on 127.0.0.1:"), message);
    } finally {
      first.running().stop();
    }
  }

  @Test
  void runsThroughTheCli() {
    CliTest.Ran help = CliTest.run("idp", "dev", "--help");
    assertEquals(0, help.code());
    assertTrue(help.stdout().startsWith("Usage: udibo-oauth2 idp dev [--config <file>]"));
    CliTest.Ran usage = CliTest.run("--help");
    assertTrue(usage.stdout().contains("idp dev        Run a local identity provider"));
    CliTest.Ran bad = CliTest.run("idp", "dev", "--port", "x");
    assertEquals(1, bad.code());
    assertTrue(bad.stderr().contains("--port must be an integer between 0 and 65535"));
  }
}
