package com.udibo.oauth2.identity;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class LegacyPasswordsTest {
  private static final Secret DJANGO_PASSWORD = Secret.of("correct horse battery staple");
  private static final String DJANGO_HASH =
      "pbkdf2_sha256$100000$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=";
  private static final String PHC_HASH =
      "$pbkdf2-sha256$i=100000$AQIDBAUGBwgJCgsMDQ4PEA$ftOFRW9rEf44G4LTTpOER237yEdk9NMG/2LcdIRmFaQ";
  private static final Pbkdf2Verifier PBKDF2 = new Pbkdf2Verifier();

  private static String checksum(int bytes) {
    byte[] b = new byte[bytes];
    java.util.Arrays.fill(b, (byte) 7);
    return Base64.getEncoder().encodeToString(b);
  }

  private static String phcSalt(int bytes) {
    byte[] b = new byte[bytes];
    java.util.Arrays.fill(b, (byte) 3);
    return Base64.getEncoder().withoutPadding().encodeToString(b);
  }

  private static boolean verify(String password, String phc) {
    return PBKDF2.verify(Secret.of(password), Secret.of(phc));
  }

  private static boolean can(String phc) {
    return PBKDF2.canVerify(Secret.of(phc));
  }

  /** conformance/vectors/phc.json. */
  @TestFactory
  @SuppressWarnings("unchecked")
  Stream<DynamicTest> phcVectors() {
    return Fixtures.cases("phc.json", "cases").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                (String) c.get("name"),
                () -> {
                  Optional<PhcHash> parsed = PhcHash.parse((String) c.get("input"));
                  Map<String, Object> result = (Map<String, Object>) c.get("result");
                  if (result == null) {
                    assertEquals(Optional.empty(), parsed);
                    return;
                  }
                  PhcHash phc = parsed.orElseThrow();
                  assertEquals(result.get("id"), phc.id());
                  Object version = result.get("version");
                  assertEquals(
                      version == null
                          ? OptionalInt.empty()
                          : OptionalInt.of(((Number) version).intValue()),
                      phc.version());
                  assertEquals(result.get("params"), phc.params());
                  assertEquals(
                      Optional.ofNullable((String) result.get("salt_hex")),
                      phc.salt().map(HexFormat.of()::formatHex));
                  assertEquals(
                      Optional.ofNullable((String) result.get("hash_hex")),
                      phc.hash().map(HexFormat.of()::formatHex));
                }));
  }

  @Test
  void parsesPhcStringsAsTypeScriptDoes() {
    PhcHash parsed = PhcHash.parse("$scrypt$c29tZXNhbHQ$c29tZWhhc2g").orElseThrow();
    assertEquals(OptionalInt.empty(), parsed.version());
    assertTrue(parsed.params().isEmpty());
    assertArrayEquals("somesalt".getBytes(StandardCharsets.UTF_8), parsed.salt().orElseThrow());
    assertArrayEquals("somehash".getBytes(StandardCharsets.UTF_8), parsed.hash().orElseThrow());
    for (String input :
        List.of(
            "not-a-phc-string",
            "",
            "$",
            "$argon2id$v=abc$c2FsdA",
            "$argon2id$v=$c2FsdA",
            "$argon2id$v=99999999999$c2FsdA",
            "$a$v=4294967296$c2FsdA",
            "$a$c2-sdA")) {
      assertEquals(Optional.empty(), PhcHash.parse(input), input);
    }
    PhcHash padded = PhcHash.parse("$scrypt$c2FsdA==$aGFzaA").orElseThrow();
    // A padded salt with no params field reads as params, as in TypeScript.
    assertEquals("=", padded.params().get("c2FsdA"));
    assertArrayEquals("hash".getBytes(StandardCharsets.UTF_8), padded.salt().orElseThrow());
    PhcHash noEq = PhcHash.parse("$a$x=1,novalue$c2FsdA").orElseThrow();
    assertEquals(Map.of("x", "1"), noEq.params());
    assertEquals(OptionalInt.of(4), PhcHash.parse("$a$v=4").orElseThrow().version());
  }

  @Test
  void comparesAndPrintsWithoutTheSaltOrHash() {
    PhcHash a = PhcHash.parse("$a$v=1$k=v$c2FsdA$aGFzaA").orElseThrow();
    PhcHash b = PhcHash.parse("$a$v=1$k=v$c2FsdA$aGFzaA").orElseThrow();
    assertEquals(a, b);
    assertEquals(a.hashCode(), b.hashCode());
    assertNotEquals(a, PhcHash.parse("$a$v=1$k=v$c2FsdA$aGFzaQ").orElseThrow());
    assertNotEquals(a, PhcHash.parse("$b$v=1$k=v$c2FsdA$aGFzaA").orElseThrow());
    assertNotEquals(a, PhcHash.parse("$a$v=2$k=v$c2FsdA$aGFzaA").orElseThrow());
    assertNotEquals(a, PhcHash.parse("$a$v=1$k=w$c2FsdA$aGFzaA").orElseThrow());
    assertNotEquals(a, PhcHash.parse("$a$v=1$k=v$c2FsdQ$aGFzaA").orElseThrow());
    assertNotEquals(a, (Object) "a");
    assertEquals(
        "PhcHash[id=a, version=1, params={k=v}, salt=[REDACTED], hash=[REDACTED]]", a.toString());
    assertEquals(
        "PhcHash[id=bcrypt, version=null, params={}, salt=null, hash=null]",
        PhcHash.parse("$bcrypt").orElseThrow().toString());
    // The accessors hand out copies.
    a.salt().orElseThrow()[0] = 0;
    assertEquals(a, b);
  }

  @Test
  void verifiesDjangoAndPhcHashes() {
    assertEquals("pbkdf2", PBKDF2.id());
    assertEquals("django", new Pbkdf2Verifier("django").id());
    assertEquals("Pbkdf2Verifier[id=pbkdf2]", PBKDF2.toString());
    assertTrue(can(DJANGO_HASH));
    assertTrue(PBKDF2.verify(DJANGO_PASSWORD, Secret.of(DJANGO_HASH)));
    assertFalse(verify("wrong password", DJANGO_HASH));
    assertTrue(can(PHC_HASH));
    assertTrue(PBKDF2.verify(DJANGO_PASSWORD, Secret.of(PHC_HASH)));
    assertFalse(verify("nope", PHC_HASH));
  }

  @Test
  void verifiesPasslibHashesWhoseSaltAndChecksumWriteDotForPlus() {
    String[][] cases = {
      {
        "password",
        "$pbkdf2-sha256$6400$0ZrzXitFSGltTQnBWOsdAw$Y11AchqV4b0sUisdZd0Xr97KWoymNE0LNNrnEgY4H9M"
      },
      {
        "correct horse battery staple",
        "$pbkdf2-sha256$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk"
      },
      {
        "correct horse battery staple",
        "$pbkdf2-sha512$25000$ep1XkerBkkQ9nEqf2h7GMA$OHC.QKuoWT.0XCH3ZICo1XISuV8XWl0/QCT9n37aobxKzOdjc1zmFFVaM0XiKLGJcOV8vojkMdu6SrOpqMcH7Q"
      },
      {
        "correct horse battery staple",
        "$pbkdf2$131000$wReUNvFYXAr3uXZKEzChSw$o/M4.bR5yaQYiGcm4royyrwt4ds"
      },
    };
    for (String[] c : cases) {
      assertTrue(can(c[1]), c[1]);
      assertTrue(verify(c[0], c[1]), c[1]);
      assertFalse(verify("wrong password", c[1]), c[1]);
    }
  }

  @Test
  void declinesMalformedPasslibAndForeignHashes() {
    List<String> declined =
        new ArrayList<>(
            List.of(
                "$pbkdf2-sha256$029000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
                "$pbkdf2-sha256$0$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
                "$pbkdf2-sha256$2000001$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
                "$pbkdf2-md5$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
                "$pbkdf2-sha256$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk$extra",
                "$pbkdf2-sha256$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EF",
                "$pbkdf2-sha256$29000$abcde$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
                "$pbkdf2-sha256$29000$SZSo+P6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
                "$pbkdf2-sha256$29000$$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
                "$pbkdf2-sha256$12345678901$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
                "$pbkdf2-sha256$2a$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
                "$pbkdf2x$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
                "$2b$12$abcdefghijklmnopqrstuv",
                "pbkdf2_sha256$notanumber$salt$aGFzaA==",
                "pbkdf2_sha256$100000$salt",
                "pbkdf2_md5$1000$salt$aGFzaA==",
                "plaintext",
                "garbage",
                "pbkdf2_sha256$100000$saltysaltZ12$",
                "pbkdf2_sha256$100000$saltysaltZ12$aGFzaGhhc2g=",
                "pbkdf2_sha256$99999999999$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=",
                "pbkdf2_sha256$1.5$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=",
                "pbkdf2_sha256$-5$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=",
                "pbkdf2_sha256$$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=",
                "pbkdf2_sha256$1e$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=",
                "pbkdf2_sha256$0x$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=",
                "pbkdf2_sha256$0x-1$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=",
                "pbkdf2_sha256$0b2$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=",
                "pbkdf2_sha256$1e99999999999$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=",
                "pbkdf2_sha256$100000$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx-gNvTs=",
                "$pbkdf2-sha256$i=$AQIDBAUGBwgJCgsMDQ4PEA$ftOFRW9rEf44G4LTTpOER237yEdk9NMG/2LcdIRmFaQ",
                "$pbkdf2-sha256$x=1$AQIDBAUGBwgJCgsMDQ4PEA$ftOFRW9rEf44G4LTTpOER237yEdk9NMG/2LcdIRmFaQ",
                "$pbkdf2-sha256$i=1$AQIDBAUGBwgJCgsMDQ4PEA",
                "$pbkdf2-sha256$i=1$!!!$ftOFRW9rEf44G4LTTpOER237yEdk9NMG/2LcdIRmFaQ",
                "$pbkdf2-md5$i=1$AQIDBAUGBwgJCgsMDQ4PEA$ftOFRW9rEf44G4LTTpOER237yEdk9NMG/2LcdIRmFaQ"));
    declined.add("");
    for (String phc : declined) {
      assertFalse(can(phc), phc);
      assertFalse(PBKDF2.verify(DJANGO_PASSWORD, Secret.of(phc)), phc);
    }
  }

  @Test
  void readsIterationsAsJavaScriptNumberDoes() {
    String hash = "EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=";
    for (String iterations : List.of(" 100000", "1e5", "0x186a0", "100000.0", "0o303240")) {
      assertTrue(
          PBKDF2.verify(
              DJANGO_PASSWORD, Secret.of("pbkdf2_sha256$" + iterations + "$saltysaltZ12$" + hash)),
          iterations);
    }
    assertTrue(
        PBKDF2.verify(DJANGO_PASSWORD, Secret.of(PHC_HASH.replace("i=100000", "rounds=100000"))));
    assertEquals(-1, Pbkdf2Verifier.iterations("4294967296"));
    assertEquals(4294967295L, Pbkdf2Verifier.iterations("4294967295"));
    assertEquals(-1, Pbkdf2Verifier.iterations("Infinity"));
    assertEquals(-1, Pbkdf2Verifier.iterations("0xzz"));
    assertEquals(-1, Pbkdf2Verifier.iterations("100e2147483647"));
  }

  @Test
  void boundsIterationsTimesChecksumBlocks() {
    String twoBlocks =
        "pbkdf2_sha256$10000$saltysaltZ12$myf3HCKYVTXlQiydhRgZfqamHh4J5MC4Fq/niwz1p2AthXMiNhbwR4j+ShYqp+W62ERNMvkCfny5/zDwKznLlw==";
    assertTrue(can(twoBlocks));
    assertTrue(PBKDF2.verify(DJANGO_PASSWORD, Secret.of(twoBlocks)));
    assertTrue(can("pbkdf2_sha256$1000000$saltysaltZ12$" + checksum(64)));
    assertFalse(can("pbkdf2_sha256$1000001$saltysaltZ12$" + checksum(64)));
    assertTrue(can("pbkdf2_sha256$2000000$saltysaltZ12$" + checksum(32)));
    assertFalse(can("pbkdf2_sha256$2000001$saltysaltZ12$" + checksum(32)));
    // A SHA-1 checksum of 64 bytes is four derives.
    assertFalse(can("pbkdf2_sha1$500001$saltysaltZ12$" + checksum(64)));
    assertTrue(can("pbkdf2_sha512$1000000$saltysaltZ12$" + checksum(64)));
    assertFalse(can("pbkdf2_sha512$1000001$saltysaltZ12$" + checksum(64)));
    assertTrue(can("pbkdf2_sha1$2000000$saltysaltZ12$" + checksum(20)));
    assertFalse(can("pbkdf2_sha1$2000001$saltysaltZ12$" + checksum(20)));
    assertTrue(can("pbkdf2_sha1$666666$saltysaltZ12$" + checksum(60)));
    assertFalse(can("pbkdf2_sha1$666667$saltysaltZ12$" + checksum(60)));
  }

  @Test
  void declinesLongChecksumsSaltsAndStrings() {
    for (String phc :
        List.of(
            "pbkdf2_sha256$1$saltysaltZ12$" + checksum(65),
            "$pbkdf2-sha256$i=1$" + phcSalt(1025) + "$" + checksum(32),
            "pbkdf2_sha256$1$" + "s".repeat(1025) + "$" + checksum(32),
            "pbkdf2_sha256$1$saltysaltZ12$" + "A".repeat(2020),
            "$pbkdf2-sha256$i=1$" + "A".repeat(2030) + "$" + "A".repeat(43))) {
      assertFalse(can(phc));
      assertFalse(PBKDF2.verify(DJANGO_PASSWORD, Secret.of(phc)));
    }
    assertTrue(can("$pbkdf2-sha256$i=1$" + phcSalt(1024) + "$" + checksum(32)));
  }

  private record Fake(String id, String prefix, Object answer) implements LegacyPasswordVerifier {
    @Override
    public boolean canVerify(Secret phc) {
      if (prefix.equals("throw")) {
        throw new IllegalStateException("broken canVerify");
      }
      return phc.expose().startsWith(prefix);
    }

    @Override
    public boolean verify(Secret password, Secret phc) throws Exception {
      if (answer instanceof Exception e) {
        throw e;
      }
      return (Boolean) answer;
    }
  }

  @Test
  void selectsAndRoutesToTheMatchingVerifier() throws Exception {
    Fake broken = new Fake("broken", "throw", false);
    Fake yes = new Fake("yes", "$yes", true);
    Fake failing = new Fake("failing", "$fail", new IllegalStateException("db"));
    Fake skipped = new Fake("skipped", "$skip", new PasswordNotCheckedException("budget"));
    Fake interrupted = new Fake("interrupted", "$int", new InterruptedException());
    List<LegacyPasswordVerifier> verifiers =
        List.of(broken, yes, failing, skipped, interrupted, PBKDF2);
    Secret pw = Secret.of("pw");
    assertEquals(Optional.of(yes), LegacyPasswords.find(verifiers, Secret.of("$yes$1")));
    assertEquals(Optional.of(PBKDF2), LegacyPasswords.find(verifiers, Secret.of(DJANGO_HASH)));
    assertEquals(Optional.empty(), LegacyPasswords.find(verifiers, Secret.of("$none")));
    assertTrue(LegacyPasswords.verify(verifiers, pw, Secret.of("$yes$1")));
    assertFalse(LegacyPasswords.verify(verifiers, pw, Secret.of("$none")));
    assertFalse(LegacyPasswords.verify(verifiers, pw, Secret.of("$fail")));
    assertTrue(LegacyPasswords.verify(verifiers, DJANGO_PASSWORD, Secret.of(DJANGO_HASH)));
    PasswordNotCheckedException notChecked =
        assertThrows(
            PasswordNotCheckedException.class,
            () -> LegacyPasswords.verify(verifiers, pw, Secret.of("$skip")));
    assertEquals("budget", notChecked.getMessage());
    assertThrows(
        InterruptedException.class, () -> LegacyPasswords.verify(verifiers, pw, Secret.of("$int")));
    assertEquals("password not checked", new PasswordNotCheckedException().getMessage());
    assertThrows(NullPointerException.class, () -> new Pbkdf2Verifier(null));
  }
}
