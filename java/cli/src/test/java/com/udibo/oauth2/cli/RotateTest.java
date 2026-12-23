package com.udibo.oauth2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.RotatingSigningKeyProvider;
import com.udibo.oauth2.SigningAlgorithm;
import com.udibo.oauth2.SigningKey;
import com.udibo.oauth2.internal.Json;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RotateTest {
  @TempDir Path dir;

  static Map<String, Object> jwk(SigningAlgorithm alg) {
    return new LinkedHashMap<>(
        Json.parseObject(
            SigningKey.generate(alg).exportJwk().expose().getBytes(StandardCharsets.UTF_8)));
  }

  String write(String name, Object value) throws IOException {
    Path path = dir.resolve(name);
    Files.writeString(path, value instanceof String text ? text : Json.write(value));
    return path.toString();
  }

  static Object parse(String text) {
    return Json.parse(text);
  }

  @SuppressWarnings("unchecked")
  static Map<String, Object> read(String path) throws IOException {
    return (Map<String, Object>) Json.parse(Files.readAllBytes(Path.of(path)));
  }

  @SuppressWarnings("unchecked")
  static List<String> kids(Object list) {
    List<String> kids = new ArrayList<>();
    for (Object jwk : (List<Object>) list) {
      kids.add((String) ((Map<String, Object>) jwk).get("kid"));
    }
    return kids;
  }

  @SuppressWarnings("unchecked")
  static Map<String, Object> at(Object list, int index) {
    return (Map<String, Object>) ((List<Object>) list).get(index);
  }

  List<String> files() throws IOException {
    try (Stream<Path> paths = Files.list(dir)) {
      return paths.map(p -> p.getFileName().toString()).sorted().toList();
    }
  }

  static CliTest.Ran rotate(String... args) {
    String[] full = new String[args.length + 2];
    full[0] = "oidc";
    full[1] = "rotate";
    System.arraycopy(args, 0, full, 2, args.length);
    return CliTest.run(full);
  }

  @Test
  void promotesANewKeyAndMovesTheOldOneToPreviousPrintingNoPrivateKey() throws IOException {
    Map<String, Object> old = jwk(SigningAlgorithm.ES256);
    String keys = write("keys.json", old);
    CliTest.Ran ran = rotate("--keys", keys, "--out", keys, "--token-lifetime", "3600");
    assertEquals(0, ran.code(), ran.stderr());
    assertEquals("", ran.stdout());
    Map<String, Object> rotated = read(keys);
    String newKid = kids(rotated.get("current")).get(0);
    assertNotEquals(old.get("kid"), newKid);
    assertEquals(List.of(old.get("kid")), kids(rotated.get("previous")));
    assertTrue(ran.stderr().contains("kid " + newKid + " now signs"));
    assertTrue(ran.stderr().contains("(3600 s)"));
    assertFalse(ran.stderr().contains((String) old.get("d")));
    assertFalse(ran.stderr().contains("\"d\""));
    assertEquals(List.of("keys.json"), files());
    if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
      assertEquals(
          "rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(Path.of(keys))));
    }
    String text = Files.readString(Path.of(keys));
    assertTrue(text.startsWith("{\n  \"current\": [\n    {\n      \""), text);
    assertTrue(text.endsWith("\n  ]\n}\n"), text);
  }

  @Test
  @SuppressWarnings("unchecked")
  void writesAKeySetTheRotatingProviderLoadsSigningWithTheNewKey() throws IOException {
    String keys = write("keys.json", jwk(SigningAlgorithm.ES256));
    String out = dir.resolve("out.json").toString();
    assertEquals(0, rotate("--keys", keys, "--out", out, "--token-lifetime", "60").code());
    Map<String, Object> rotated = read(out);
    List<SigningKey> current = new ArrayList<>();
    for (Object jwk : (List<Object>) rotated.get("current")) {
      current.add(SigningKey.fromJwk((Map<String, Object>) jwk));
    }
    List<SigningKey> previous = new ArrayList<>();
    for (Object jwk : (List<Object>) rotated.get("previous")) {
      previous.add(SigningKey.fromJwk((Map<String, Object>) jwk));
    }
    RotatingSigningKeyProvider provider = new RotatingSigningKeyProvider(current, previous);
    assertEquals(kids(rotated.get("current")).get(0), provider.signingKey(null).kid());
    assertEquals(2, provider.publicJwks().size());
  }

  @Test
  void rotatesOnlyTheAlgKeyKeepingTheOthersAndEarlierPreviousKeys() throws IOException {
    Map<String, Object> es = jwk(SigningAlgorithm.ES256);
    Map<String, Object> rs = jwk(SigningAlgorithm.RS256);
    Map<String, Object> older = jwk(SigningAlgorithm.RS256);
    String keys =
        write("keys.json", Map.of("current", List.of(es, rs), "previous", List.of(older)));
    CliTest.Ran ran =
        rotate("--keys", keys, "--stdout", "--alg", "RS256", "--token-lifetime", "60");
    assertEquals(0, ran.code(), ran.stderr());
    @SuppressWarnings("unchecked")
    Map<String, Object> rotated = (Map<String, Object>) parse(ran.stdout());
    List<String> current = kids(rotated.get("current"));
    assertEquals(es.get("kid"), current.get(0));
    assertNotEquals(rs.get("kid"), current.get(1));
    assertEquals("RS256", at(rotated.get("current"), 1).get("alg"));
    assertEquals(List.of(rs.get("kid"), older.get("kid")), kids(rotated.get("previous")));
    assertEquals(List.of("keys.json"), files());
  }

  @Test
  @SuppressWarnings("unchecked")
  void acceptsAListOfCurrentKeysAndRotatesTheDefaultKeyWithoutAlg() throws IOException {
    Map<String, Object> es = jwk(SigningAlgorithm.ES256);
    Map<String, Object> rs = jwk(SigningAlgorithm.RS256);
    String keys = write("keys.json", List.of(es, rs));
    CliTest.Ran ran = rotate("--keys", keys, "--stdout", "--token-lifetime", "60");
    Map<String, Object> rotated = (Map<String, Object>) parse(ran.stdout());
    assertEquals(List.of(es.get("kid")), kids(rotated.get("previous")));
    assertEquals(rs.get("kid"), kids(rotated.get("current")).get(1));
  }

  @Test
  @SuppressWarnings("unchecked")
  void takesFlagEqualsValueASingleCurrentKeyObjectAndKeysWithoutAlg() throws IOException {
    Map<String, Object> rs = jwk(SigningAlgorithm.RS256);
    rs.remove("alg");
    Map<String, Object> es = jwk(SigningAlgorithm.ES256);
    es.remove("alg");
    String keys = write("keys.json", Map.of("current", es, "previous", List.of(rs)));
    CliTest.Ran ran = rotate("--keys=" + keys, "--stdout", "--token-lifetime=60");
    assertEquals(0, ran.code(), ran.stderr());
    Map<String, Object> rotated = (Map<String, Object>) parse(ran.stdout());
    assertEquals("ES256", at(rotated.get("current"), 0).get("alg"));
    assertEquals(2, ((List<Object>) rotated.get("previous")).size());
  }

  @Test
  void namesAKeyWithoutKidByTheThumbprintTheProviderPublishesItUnder() throws IOException {
    Map<String, Object> old = jwk(SigningAlgorithm.ES256);
    old.remove("kid");
    String published = SigningKey.fromJwk(old).kid();
    String keys = write("keys.json", old);
    CliTest.Ran ran = rotate("--keys", keys, "--stdout", "--token-lifetime", "60");
    assertTrue(ran.stderr().contains("kid " + published + " is previous"), ran.stderr());
  }

  @Test
  void printsTheWholeSuccessMessageWithTheRemovalTime() throws IOException {
    Map<String, Object> old = jwk(SigningAlgorithm.ES256);
    String keys = write("keys.json", old);
    Clock clock = Clock.fixed(Instant.parse("2026-01-02T03:04:05Z"), ZoneOffset.UTC);
    CliTest.Ran ran =
        CliTest.run(clock, "oidc", "rotate", "--keys", keys, "--stdout", "--token-lifetime", "60");
    @SuppressWarnings("unchecked")
    String newKid = kids(((Map<String, Object>) parse(ran.stdout())).get("current")).get(0);
    assertEquals(
        String.join(
            "\n",
            "Rotated the ES256 signing key: kid "
                + newKid
                + " now signs, kid "
                + old.get("kid")
                + " is previous.",
            "",
            "Deploy the new key set to every instance. Keep the previous key published",
            "until every token it signed has expired: the token lifetime (60 s)",
            "plus 5 minutes for clock skew, counted from when the last instance",
            "stops signing with it.",
            "Remove kid "
                + old.get("kid")
                + " from previous no earlier than 2026-01-02T03:10:05.000Z",
            "if you deploy now.",
            ""),
        ran.stderr());
  }

  @Test
  void writesOutAndPrintsTheSameSetWhenGivenBoth() throws IOException {
    String keys = write("keys.json", jwk(SigningAlgorithm.ES256));
    String out = dir.resolve("out.json").toString();
    CliTest.Ran ran = rotate("--keys", keys, "--out", out, "--stdout", "--token-lifetime", "60");
    assertEquals(Files.readString(Path.of(out)), ran.stdout());
  }

  @Test
  void takesTheLastOfARepeatedFlag() throws IOException {
    String keys = write("keys.json", jwk(SigningAlgorithm.ES256));
    CliTest.Ran ran =
        rotate("--keys", "missing.json", "--keys", keys, "--stdout", "--token-lifetime", "1");
    assertEquals(0, ran.code(), ran.stderr());
  }

  @Test
  void refusesMalformedInputAndArgumentsWithoutWritingAnything() throws IOException {
    Map<String, Object> jwk = jwk(SigningAlgorithm.ES256);
    String good = write("good.json", jwk);
    String out = dir.resolve("rotated.json").toString();
    String notJson = write("not.json", "{");
    Map<String, Object> pub = new LinkedHashMap<>(jwk);
    pub.remove("d");
    String publicOnly = write("public.json", pub);
    String empty = write("empty.json", "{\"current\":[]}");
    String notASet = write("string.json", "\"not a key\"");
    String badPrevious =
        write("bad-previous.json", Map.of("current", List.of(jwk), "previous", jwk));
    String notAJwk = write("not-a-jwk.json", List.of(jwk, 42));
    Map<String, Object> okp = new LinkedHashMap<>(jwk);
    okp.put("kty", "OKP");
    okp.remove("alg");
    String noAlg = write("no-alg.json", okp);
    String missing = dir.resolve("missing.json").toString();
    List<String> before = files();
    Object[][] cases = {
      {
        new String[] {"--keys", good, "--token-lifetime", "60"},
        "oidc rotate writes private keys: pass --out <file>, or --stdout to print them"
      },
      {new String[] {"--out", out, "--token-lifetime", "60"}, "oidc rotate needs --keys <file>"},
      {new String[] {"--keys", good, "--out", out}, "oidc rotate needs --token-lifetime <seconds>"},
      {
        new String[] {"--keys", "{\"d\":\"x\"}", "--stdout", "--token-lifetime", "60"},
        "--keys takes the path of a key set file, not the key itself"
      },
      {
        new String[] {"--keys", good, "--stdout", "--token-lifetime", "0"},
        "--token-lifetime must be a positive whole number of seconds up to 315360000 (10 years),"
            + " got: 0"
      },
      {
        new String[] {"--keys", good, "--stdout", "--token-lifetime", "315360001"},
        "--token-lifetime must be a positive whole number of seconds up to 315360000 (10 years),"
            + " got: 315360001"
      },
      {
        new String[] {"--keys", good, "--stdout", "--token-lifetime", "060"},
        "--token-lifetime must be a positive whole number of seconds up to 315360000 (10 years),"
            + " got: 060"
      },
      {
        new String[] {"--keys", good, "--stdout", "--token-lifetime", "99999999999999999999"},
        "--token-lifetime must be a positive whole number of seconds up to 315360000 (10 years),"
            + " got: 99999999999999999999"
      },
      {
        new String[] {"--keys", good, "--stdout", "--token-lifetime", "60", "--alg", "HS256"},
        "oidc rotate --alg must be one of ES256, RS256, ML-DSA-44, ML-DSA-65, ML-DSA-87, got:"
            + " HS256"
      },
      {
        new String[] {"--keys", good, "--stdout", "--token-lifetime", "60", "--alg", "RS256"},
        "the key set has no current RS256 key to rotate"
      },
      {
        new String[] {"--keys", good, "--stdout", "--token-lifetime", "60", "--secret"},
        "oidc rotate does not take --secret"
      },
      {
        new String[] {"--keys", good, "--stdout", "--token-lifetime", "60", "{\"d\":1}"},
        "oidc rotate does not take (not shown)"
      },
      {new String[] {"--keys", "--stdout", "--token-lifetime", "60"}, "--keys needs a value"},
      {new String[] {"--stdout", "--token-lifetime"}, "--token-lifetime needs a value"},
      {
        new String[] {"--keys", notJson, "--stdout", "--token-lifetime", "60"},
        notJson + " is not JSON"
      },
      {
        new String[] {"--keys", missing, "--stdout", "--token-lifetime", "60"},
        "could not read the --keys file (ENOENT)"
      },
      {
        new String[] {"--keys", publicOnly, "--stdout", "--token-lifetime", "60"},
        publicOnly + " must hold private signing keys: current[0] has no private key"
      },
      {
        new String[] {"--keys", empty, "--stdout", "--token-lifetime", "60"},
        empty + " must list at least one current key"
      },
      {
        new String[] {"--keys", notASet, "--stdout", "--token-lifetime", "60"},
        notASet + " must hold a JWK, a list of JWKs, or { current, previous }"
      },
      {
        new String[] {"--keys", badPrevious, "--stdout", "--token-lifetime", "60"},
        badPrevious + " previous must be a list of JWKs"
      },
      {
        new String[] {"--keys", notAJwk, "--stdout", "--token-lifetime", "60"},
        notAJwk + " must hold JWK objects"
      },
      {
        new String[] {"--keys", noAlg, "--stdout", "--token-lifetime", "60"},
        noAlg + " current[0] has no alg; add the key's \"alg\""
      },
    };
    for (Object[] c : cases) {
      CliTest.Ran ran = rotate((String[]) c[0]);
      assertEquals(1, ran.code(), String.join(" ", (String[]) c[0]));
      assertEquals("error: " + c[1] + "\n", ran.stderr());
      assertEquals("", ran.stdout());
      assertFalse(ran.stderr().contains((String) jwk.get("d")));
    }
    assertEquals(before, files());
  }

  @Test
  void refusesASymlinkedOrNonRegularOutAndLeavesNoTemporaryFileBehind() throws IOException {
    String keys = write("keys.json", jwk(SigningAlgorithm.ES256));
    Path link = dir.resolve("link.json");
    Files.createSymbolicLink(link, Path.of(keys));
    CliTest.Ran ran = rotate("--keys", keys, "--out", link.toString(), "--token-lifetime", "60");
    assertEquals("error: --out is a symlink; pass the path of the file itself\n", ran.stderr());
    Path folder = Files.createDirectory(dir.resolve("folder"));
    ran = rotate("--keys", keys, "--out", folder.toString(), "--token-lifetime", "60");
    assertEquals("error: --out must be a regular file or a new path\n", ran.stderr());
    ran =
        rotate(
            "--keys",
            keys,
            "--out",
            dir.resolve("none/out.json").toString(),
            "--token-lifetime",
            "60");
    assertEquals("error: could not write the --out file (ENOENT)\n", ran.stderr());
    assertEquals(List.of("folder", "keys.json", "link.json"), files());
  }

  @Test
  void warnsWhenTheRewrittenFileLosesItsMode() throws IOException {
    if (!dir.getFileSystem().supportedFileAttributeViews().contains("unix")) {
      return;
    }
    String keys = write("keys.json", jwk(SigningAlgorithm.ES256));
    Files.setPosixFilePermissions(Path.of(keys), PosixFilePermissions.fromString("rw-r-----"));
    CliTest.Ran ran = rotate("--keys", keys, "--out", keys, "--token-lifetime", "60");
    assertEquals(0, ran.code(), ran.stderr());
    assertTrue(
        ran.stderr()
            .endsWith(
                "\n\nThe rewritten key file is private to this user (mode 600); it had mode 640."
                    + " Restore what the service that reads it needs.\n"),
        ran.stderr());
  }

  @Test
  void reportsOwnerAndGroupChangesAndFileFailures() {
    assertEquals(
        "owner 1, group 2, mode 644",
        Rotate.resetPermissions(
            Map.of("uid", 1, "gid", 2, "mode", 0100644),
            Map.of("uid", 3, "gid", 4, "mode", 0100600)));
    assertEquals(
        null,
        Rotate.resetPermissions(
            Map.of("uid", 1, "gid", 2, "mode", 0600), Map.of("uid", 1, "gid", 2, "mode", 0600)));
    assertEquals("EACCES", Rotate.reason(new java.nio.file.AccessDeniedException("x")));
    assertEquals("EEXIST", Rotate.reason(new java.nio.file.FileAlreadyExistsException("x")));
    assertEquals("IOException", Rotate.reason(new IOException("x")));
  }

  @Test
  void rotatesAnMlDsaKeyWhereThePlatformSignsWithIt() throws IOException {
    Map<String, Object> key;
    try {
      key = jwk(SigningAlgorithm.ML_DSA_44);
    } catch (IllegalArgumentException e) {
      return;
    }
    String keys = write("keys.json", key);
    CliTest.Ran ran = rotate("--keys", keys, "--stdout", "--token-lifetime", "60");
    assertEquals(0, ran.code(), ran.stderr());
    assertTrue(ran.stderr().startsWith("Rotated the ML-DSA-44 signing key"));
  }

  @Test
  void neverEchoesAMalformedPrivateKeyMember() throws IOException {
    Map<String, Object> jwk = jwk(SigningAlgorithm.ES256);
    jwk.remove("kid");
    jwk.put("x", "not-a-coordinate-secret");
    jwk.remove("y");
    String keys = write("keys.json", jwk);
    CliTest.Ran ran = rotate("--keys", keys, "--stdout", "--token-lifetime", "60");
    assertEquals(1, ran.code());
    assertEquals("error: the key to rotate is not a valid ES256 JWK\n", ran.stderr());
    assertFalse(ran.stderr().contains("secret"));
  }
}
