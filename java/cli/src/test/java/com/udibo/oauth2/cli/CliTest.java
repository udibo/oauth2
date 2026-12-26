package com.udibo.oauth2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.SigningKey;
import com.udibo.oauth2.internal.Json;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class CliTest {
  record Ran(int code, String stdout, String stderr) {}

  static Ran run(String... args) {
    return run(Clock.systemUTC(), args);
  }

  static Ran run(Clock clock, String... args) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    ByteArrayOutputStream err = new ByteArrayOutputStream();
    int code =
        Cli.run(
            List.of(args),
            new PrintStream(out, true, StandardCharsets.UTF_8),
            new PrintStream(err, true, StandardCharsets.UTF_8),
            clock);
    return new Ran(
        code, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
  }

  @Test
  void noCommandPrintsUsageOnStderrAndFails() {
    Ran ran = run();
    assertEquals(1, ran.code());
    assertTrue(ran.stderr().contains("Usage:\n  udibo-oauth2 <command>"));
    assertTrue(ran.stderr().contains("  oidc keygen    Generate an OIDC signing key"));
    assertEquals("", ran.stdout());
  }

  @Test
  void helpPrintsTheUsageOrTheCommandsOwnOptions() {
    Ran usage = run("--help");
    assertEquals(0, usage.code());
    assertTrue(usage.stdout().contains("  -h, --help     Show this help"));
    Ran keygen = run("oidc", "keygen", "-h");
    assertEquals(0, keygen.code());
    assertTrue(
        keygen
            .stdout()
            .startsWith(
                "Usage: udibo-oauth2 oidc keygen [--alg <ES256|RS256|ML-DSA-44|ML-DSA-65|ML-DSA-87>]"));
    Ran rotate = run("oidc", "rotate", "--keys", "x", "--help");
    assertTrue(rotate.stdout().startsWith("Usage: udibo-oauth2 oidc rotate --keys <file>"));
    assertEquals(usage.stdout(), run("nope", "--help").stdout());
  }

  @Test
  void versionNamesTheProgram() {
    Ran ran = run("--version");
    assertEquals(0, ran.code());
    assertEquals("udibo-oauth2 " + Cli.version() + "\n", ran.stdout());
    assertEquals(ran.stdout(), run("-V").stdout());
    assertEquals(1, run("-V", "oidc").code());
  }

  @Test
  void unknownCommandsAreRefusedWithoutEchoingAPastedKey() {
    Ran ran = run("oidc", "{\"d\":\"secret\"}");
    assertEquals(1, ran.code());
    assertTrue(
        ran.stderr().startsWith("error: unknown command \"oidc (not shown)\"\n\nudibo-oauth2:"));
    assertFalse(ran.stderr().contains("secret"));
  }

  @Test
  void keygenPrintsOnePrivateJwkLineAndGuidance() {
    Ran ran = run("oidc", "keygen");
    assertEquals(0, ran.code(), ran.stderr());
    String line = ran.stdout().strip();
    assertFalse(line.contains("\n"));
    Map<String, Object> jwk = Json.parseObject(line.getBytes(StandardCharsets.UTF_8));
    assertEquals("ES256", jwk.get("alg"));
    assertTrue(jwk.get("d") instanceof String);
    SigningKey key = SigningKey.fromJwk(Secret.of(line));
    assertTrue(
        ran.stderr()
            .startsWith("Generated an ES256 OIDC signing key (kid " + key.kid() + ").\n\nStore"));
    assertFalse(ran.stderr().contains((String) jwk.get("d")));

    Ran rs = run("oidc", "keygen", "--alg=RS256");
    assertEquals(
        "RS256", Json.parseObject(rs.stdout().getBytes(StandardCharsets.UTF_8)).get("alg"));
    assertEquals(0, run("oidc", "keygen", "--alg", "RS256").code());
  }

  @Test
  void keygenRefusesOtherArguments() {
    Ran ran = run("oidc", "keygen", "--alg", "HS256");
    assertEquals(1, ran.code());
    assertEquals(
        "error: oidc keygen --alg must be one of ES256, RS256, ML-DSA-44, ML-DSA-65, ML-DSA-87,"
            + " got: HS256\n",
        ran.stderr());
    assertEquals("", ran.stdout());
    for (List<String> args :
        List.of(
            List.of("--alg"),
            List.of("--out", "x"),
            List.of("--alg", "ES256", "extra"),
            List.of("{\"kty\":\"EC\"}"))) {
      String[] full = new String[args.size() + 2];
      full[0] = "oidc";
      full[1] = "keygen";
      for (int i = 0; i < args.size(); i++) {
        full[i + 2] = args.get(i);
      }
      Ran refused = run(full);
      assertEquals(1, refused.code(), String.join(" ", args));
      assertTrue(
          refused.stderr().startsWith("error: oidc keygen takes only --alg <"), refused.stderr());
      assertFalse(refused.stderr().contains("kty"));
    }
  }

  @Test
  void keygenReportsAnAlgorithmThePlatformCannotGenerate() {
    Ran ran = run("oidc", "keygen", "--alg", "ML-DSA-44");
    if (ran.code() != 0) {
      assertEquals(1, ran.code());
      assertEquals(
          "error: ML-DSA-44 signing is unavailable. Use a JDK that provides ML-DSA, such as JDK 24 or later or a JDK 21 build with ML-DSA support.\n",
          ran.stderr());
    } else {
      assertEquals(0, ran.code(), ran.stderr());
      assertEquals(
          "ML-DSA-44", Json.parseObject(ran.stdout().getBytes(StandardCharsets.UTF_8)).get("alg"));
    }
  }
}
