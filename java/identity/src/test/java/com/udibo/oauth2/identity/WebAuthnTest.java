package com.udibo.oauth2.identity;

import static com.udibo.oauth2.identity.PasskeyFixtures.CHALLENGE;
import static com.udibo.oauth2.identity.PasskeyFixtures.ORIGIN;
import static com.udibo.oauth2.identity.PasskeyFixtures.RP_ID;
import static com.udibo.oauth2.identity.PasskeyFixtures.attestationObject;
import static com.udibo.oauth2.identity.PasskeyFixtures.attestedTail;
import static com.udibo.oauth2.identity.PasskeyFixtures.authData;
import static com.udibo.oauth2.identity.PasskeyFixtures.clientData;
import static com.udibo.oauth2.identity.PasskeyFixtures.key;
import static com.udibo.oauth2.identity.PasskeyFixtures.sha256;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.identity.PasskeyFixtures.TestKey;
import com.udibo.oauth2.identity.WebAuthn.AssertionInput;
import com.udibo.oauth2.identity.WebAuthn.Ceremony;
import com.udibo.oauth2.identity.WebAuthn.Expected;
import com.udibo.oauth2.identity.WebAuthn.Invalid;
import com.udibo.oauth2.identity.WebAuthn.RegistrationInput;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

class WebAuthnTest {
  private static final HexFormat HEX = HexFormat.of();
  private static final byte[] CREDENTIAL_ID = new byte[16];

  static {
    Arrays.fill(CREDENTIAL_ID, (byte) 0x0f);
  }

  private static Expected expected() {
    return expected(List.of());
  }

  private static Expected expected(List<String> topOrigins) {
    return new Expected(CHALLENGE, List.of(ORIGIN), topOrigins, RP_ID);
  }

  private static byte[] ed25519Cose() {
    Map<Object, Object> cose = new LinkedHashMap<>();
    cose.put(1, 1);
    cose.put(3, -8);
    cose.put(-1, 6);
    byte[] x = new byte[32];
    Arrays.fill(x, (byte) 0x11);
    cose.put(-2, x);
    return CborEncoder.encode(cose);
  }

  @Nested
  class AuthenticatorDataParsing {
    @Test
    @SuppressWarnings("unchecked")
    void passesTheSharedAuthenticatorDataVectors() {
      List<Map<String, Object>> cases = Fixtures.cases("passkey-authenticator-data.json", "cases");
      assertFalse(cases.isEmpty());
      for (Map<String, Object> c : cases) {
        // Java's parser is the strict one, as Rust's, Go's and Python's are.
        Map<String, Object> expected =
            (Map<String, Object>) ((Map<String, Object>) c.get("expected")).get("rust");
        byte[] bytes = HEX.parseHex((String) c.get("authenticator_data"));
        if (Boolean.TRUE.equals(expected.get("refused"))) {
          assertThrows(
              Invalid.class, () -> WebAuthn.parseAuthenticatorData(bytes), c.get("name") + "");
        } else {
          WebAuthn.AuthenticatorData data =
              assertDoesNotThrow(() -> WebAuthn.parseAuthenticatorData(bytes));
          assertNotNull(data.attested());
          assertEquals(
              expected.get("credential_public_key"), HEX.formatHex(data.attested().publicKey()));
        }
      }
    }

    @Test
    void readsTheHeaderAndTheAttestedCredential() throws Exception {
      byte[] bytes = authData(RP_ID, 0x45, 7, attestedTail(CREDENTIAL_ID, ed25519Cose()));
      WebAuthn.AuthenticatorData data = WebAuthn.parseAuthenticatorData(bytes);
      assertArrayEquals(sha256(RP_ID.getBytes(StandardCharsets.UTF_8)), data.rpIdHash());
      assertEquals(0x45, data.flags());
      assertEquals(7, data.signCount());
      assertNotNull(data.attested());
      assertArrayEquals(CREDENTIAL_ID, data.attested().credentialId());
      assertArrayEquals(ed25519Cose(), data.attested().publicKey());
      assertEquals(
          0xFFFF_FFFFL,
          WebAuthn.parseAuthenticatorData(authData(RP_ID, 0x01, 0xFFFF_FFFFL, new byte[0]))
              .signCount());
    }

    @Test
    void refusesEveryTruncation() {
      byte[] bytes = authData(RP_ID, 0x41, 0, attestedTail(CREDENTIAL_ID, ed25519Cose()));
      for (int length = 0; length < bytes.length; length++) {
        byte[] cut = Arrays.copyOf(bytes, length);
        assertThrows(Invalid.class, () -> WebAuthn.parseAuthenticatorData(cut));
      }
    }

    @Test
    void refusesBytesAfterTheCredentialKeyOrTheExtensions() {
      byte[] tail = attestedTail(CREDENTIAL_ID, ed25519Cose());
      byte[] extra = Arrays.copyOf(tail, tail.length + 1);
      assertThrows(
          Invalid.class, () -> WebAuthn.parseAuthenticatorData(authData(RP_ID, 0x41, 0, extra)));
      byte[] extensions = CborEncoder.encode(Map.of("credProps", true));
      byte[] withExtensions = Arrays.copyOf(extensions, extensions.length + 1);
      assertThrows(
          Invalid.class,
          () -> WebAuthn.parseAuthenticatorData(authData(RP_ID, 0x81, 0, withExtensions)));
      assertDoesNotThrow(
          () -> WebAuthn.parseAuthenticatorData(authData(RP_ID, 0x81, 0, extensions)));
      assertThrows(
          Invalid.class,
          () -> WebAuthn.parseAuthenticatorData(authData(RP_ID, 0x01, 0, new byte[] {0})));
    }

    @Test
    void refusesACredentialIdLengthPastTheEnd() {
      byte[] tail = attestedTail(CREDENTIAL_ID, ed25519Cose());
      tail[16] = (byte) 0xFF;
      assertThrows(
          Invalid.class, () -> WebAuthn.parseAuthenticatorData(authData(RP_ID, 0x41, 0, tail)));
    }

    @Test
    void refusesACredentialKeyThatIsNotMinimallyEncoded() {
      byte[] cose = ed25519Cose();
      byte[] longHead = new byte[cose.length + 1];
      longHead[0] = (byte) 0xB8; // map, one-byte count
      longHead[1] = 4;
      System.arraycopy(cose, 1, longHead, 2, cose.length - 1);
      assertThrows(
          Invalid.class,
          () ->
              WebAuthn.parseAuthenticatorData(
                  authData(RP_ID, 0x41, 0, attestedTail(CREDENTIAL_ID, longHead))));
    }

    @Test
    void refusesExtensionsThatAreNotAMap() {
      byte[] extensions = CborEncoder.encode(List.of(1));
      assertThrows(
          Invalid.class,
          () -> WebAuthn.parseAuthenticatorData(authData(RP_ID, 0x81, 0, extensions)));
    }

    @Test
    void refusesBackedUpWithoutBackupEligible() throws Exception {
      WebAuthn.AuthenticatorData data =
          WebAuthn.parseAuthenticatorData(authData(RP_ID, 0x11, 0, new byte[0]));
      assertThrows(Invalid.class, data::backup);
      boolean[] both =
          WebAuthn.parseAuthenticatorData(authData(RP_ID, 0x19, 0, new byte[0])).backup();
      assertTrue(both[0] && both[1]);
    }

    @Test
    void neverThrowsAnythingElseOnArbitraryInput() {
      Random random = new Random(746);
      for (int i = 0; i < 2000; i++) {
        byte[] bytes = new byte[37 + random.nextInt(80)];
        random.nextBytes(bytes);
        bytes[32] = (byte) (bytes[32] | (i % 2 == 0 ? 0x40 : 0x80));
        try {
          WebAuthn.parseAuthenticatorData(bytes);
        } catch (Invalid expected) {
          // refused, as most random input is
        }
        try {
          WebAuthn.readCoseKey(Arrays.copyOfRange(bytes, 30, bytes.length));
        } catch (Invalid expected) {
          // refused
        }
      }
    }
  }

  @Nested
  class CoseKeys {
    @Test
    void readsAKeyOfEachAlgorithmAndVerifiesItsSignatures() throws Exception {
      List<PasskeyAlgorithm> algorithms =
          PasskeyFixtures.mlDsaAvailable()
              ? List.of(PasskeyAlgorithm.values())
              : PasskeyAlgorithm.DEFAULTS;
      byte[] message = "signed".getBytes(StandardCharsets.UTF_8);
      for (PasskeyAlgorithm algorithm : algorithms) {
        TestKey key = key(algorithm);
        WebAuthn.CoseKey read = WebAuthn.readCoseKey(key.cose());
        assertEquals(algorithm, read.algorithm());
        byte[] signature = key.sign(message);
        byte[] raw = algorithm == PasskeyAlgorithm.ES256 ? WebAuthn.derToRaw(signature) : signature;
        assertTrue(WebAuthn.verify(read, message, raw), algorithm.value());
        assertFalse(WebAuthn.verify(read, "other".getBytes(StandardCharsets.UTF_8), raw));
      }
    }

    private Map<Object, Object> ec2() {
      Map<Object, Object> cose = new LinkedHashMap<>();
      cose.put(1, 2);
      cose.put(3, -7);
      cose.put(-1, 1);
      cose.put(-2, new byte[32]);
      cose.put(-3, new byte[32]);
      return cose;
    }

    @Test
    void refusesAnEc2KeyWithTheWrongTypeCurveOrSizes() throws Exception {
      TestKey good = key(PasskeyAlgorithm.ES256);
      assertDoesNotThrow(() -> WebAuthn.readCoseKey(good.cose()));
      for (Object[] change :
          new Object[][] {{1, 1}, {-1, 2}, {-2, new byte[31]}, {-3, new byte[33]}}) {
        Map<Object, Object> cose = ec2();
        cose.put(change[0], change[1]);
        assertThrows(Invalid.class, () -> WebAuthn.readCoseKey(CborEncoder.encode(cose)));
      }
      // All-zero coordinates are not on P-256.
      assertThrows(Invalid.class, () -> WebAuthn.readCoseKey(CborEncoder.encode(ec2())));
    }

    @Test
    void refusesAnOkpKeyOnAnotherCurveOrOfAnotherSize() {
      for (Object[] change : new Object[][] {{-1, 7}, {-2, new byte[31]}, {1, 2}}) {
        Map<Object, Object> cose = new LinkedHashMap<>();
        cose.put(1, 1);
        cose.put(3, -8);
        cose.put(-1, 6);
        cose.put(-2, new byte[32]);
        cose.put(change[0], change[1]);
        assertThrows(Invalid.class, () -> WebAuthn.readCoseKey(CborEncoder.encode(cose)));
      }
    }

    private byte[] rsa(int bits) {
      byte[] n = new byte[(bits + 7) / 8];
      Arrays.fill(n, (byte) 0xFF);
      int topBits = bits % 8;
      if (topBits != 0) {
        n[0] = (byte) ((1 << topBits) - 1);
      }
      Map<Object, Object> cose = new LinkedHashMap<>();
      cose.put(1, 3);
      cose.put(3, -257);
      cose.put(-1, n);
      cose.put(-2, new byte[] {1, 0, 1});
      return CborEncoder.encode(cose);
    }

    @Test
    void boundsAnRsaModulusTo2048Through8192Bits() {
      assertThrows(Invalid.class, () -> WebAuthn.readCoseKey(rsa(2047)));
      assertDoesNotThrow(() -> WebAuthn.readCoseKey(rsa(2048)));
      assertDoesNotThrow(() -> WebAuthn.readCoseKey(rsa(8192)));
      assertThrows(Invalid.class, () -> WebAuthn.readCoseKey(rsa(8193)));
      // Leading zero bytes do not count toward the size.
      byte[] padded = rsa(2047);
      assertThrows(Invalid.class, () -> WebAuthn.readCoseKey(padded));
      Map<Object, Object> wrongType = new LinkedHashMap<>();
      wrongType.put(1, 2);
      wrongType.put(3, -257);
      wrongType.put(-1, new byte[256]);
      wrongType.put(-2, new byte[] {1, 0, 1});
      assertThrows(Invalid.class, () -> WebAuthn.readCoseKey(CborEncoder.encode(wrongType)));
    }

    @Test
    void refusesAnMlDsaKeyOfAnotherVariantsSize() {
      Map<Object, Object> cose = new LinkedHashMap<>();
      cose.put(1, 7);
      cose.put(3, -48);
      cose.put(-1, new byte[1952]);
      assertThrows(Invalid.class, () -> WebAuthn.readCoseKey(CborEncoder.encode(cose)));
      cose.put(1, 1);
      cose.put(-1, new byte[1312]);
      assertThrows(Invalid.class, () -> WebAuthn.readCoseKey(CborEncoder.encode(cose)));
    }

    @Test
    void refusesUnknownAlgorithmsAndNonMinimalEncodings() throws Exception {
      Map<Object, Object> cose = new LinkedHashMap<>();
      cose.put(1, 2);
      cose.put(3, -35);
      assertThrows(Invalid.class, () -> WebAuthn.readCoseKey(CborEncoder.encode(cose)));
      cose.put(3, "ES256");
      assertThrows(Invalid.class, () -> WebAuthn.readCoseKey(CborEncoder.encode(cose)));
      byte[] good = key(PasskeyAlgorithm.EDDSA).cose();
      byte[] trailing = Arrays.copyOf(good, good.length + 1);
      assertThrows(Invalid.class, () -> WebAuthn.readCoseKey(trailing));
      assertThrows(Invalid.class, () -> WebAuthn.readCoseKey(new byte[] {(byte) 0xA0}));
    }
  }

  @Nested
  class DerSignatures {
    private byte[] der(byte[] r, byte[] s) {
      byte[] out = new byte[6 + r.length + s.length];
      out[0] = 0x30;
      out[1] = (byte) (4 + r.length + s.length);
      out[2] = 0x02;
      out[3] = (byte) r.length;
      System.arraycopy(r, 0, out, 4, r.length);
      out[4 + r.length] = 0x02;
      out[5 + r.length] = (byte) s.length;
      System.arraycopy(s, 0, out, 6 + r.length, s.length);
      return out;
    }

    @Test
    void leftPadsShortIntegersAndStripsTheSignByte() throws Exception {
      byte[] r = new byte[33];
      r[1] = (byte) 0x80;
      byte[] raw = WebAuthn.derToRaw(der(r, new byte[] {5}));
      assertEquals((byte) 0x80, raw[0]);
      assertEquals(5, raw[63]);
      assertEquals(0, raw[62]);
    }

    @Test
    void refusesSignaturesThatAreNotStrictDer() {
      List<byte[]> bad =
          List.of(
              new byte[0],
              new byte[] {0x31, 0},
              der(new byte[] {(byte) 0x80}, new byte[] {1}),
              der(new byte[] {0, 1}, new byte[] {1}),
              der(new byte[] {}, new byte[] {1}),
              der(new byte[34], new byte[] {1}),
              Arrays.copyOf(der(new byte[] {1}, new byte[] {1}), 9),
              new byte[] {0x30, (byte) 0x81, 0});
      for (byte[] signature : bad) {
        assertThrows(Invalid.class, () -> WebAuthn.derToRaw(signature));
      }
      byte[] r = new byte[33];
      r[0] = 0;
      r[1] = 1;
      assertThrows(Invalid.class, () -> WebAuthn.derToRaw(der(r, new byte[] {1})));
    }
  }

  @Nested
  class ClientData {
    private byte[] check(String encoded, Ceremony ceremony) throws Invalid {
      return WebAuthn.checkClientData(encoded, ceremony, expected());
    }

    private String raw(String json) {
      return Crypto.base64urlEncode(json.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void acceptsTheExpectedTypeChallengeAndOrigin() throws Exception {
      String encoded = clientData("webauthn.create", "");
      assertArrayEquals(Crypto.base64urlDecode(encoded), check(encoded, Ceremony.CREATE));
      assertThrows(Invalid.class, () -> check(encoded, Ceremony.GET));
      assertDoesNotThrow(() -> check(clientData("webauthn.get", ""), Ceremony.GET));
      assertThrows(
          Invalid.class,
          () ->
              check(
                  raw(
                      "{\"type\":\"webauthn.get\",\"challenge\":\"other\",\"origin\":\""
                          + ORIGIN
                          + "\"}"),
                  Ceremony.GET));
    }

    @Test
    void refusesAByteOrderMarkInvalidUtf8AndDuplicateMembers() {
      byte[] json = Crypto.base64urlDecode(clientData("webauthn.get", ""));
      byte[] bom = new byte[json.length + 3];
      bom[0] = (byte) 0xEF;
      bom[1] = (byte) 0xBB;
      bom[2] = (byte) 0xBF;
      System.arraycopy(json, 0, bom, 3, json.length);
      assertThrows(Invalid.class, () -> check(Crypto.base64urlEncode(bom), Ceremony.GET));
      byte[] invalid = Arrays.copyOf(json, json.length);
      invalid[invalid.length - 3] = (byte) 0xFF;
      assertThrows(Invalid.class, () -> check(Crypto.base64urlEncode(invalid), Ceremony.GET));
      assertThrows(
          Invalid.class,
          () -> check(clientData("webauthn.get", ",\"type\":\"webauthn.get\""), Ceremony.GET));
      assertThrows(Invalid.class, () -> check("!", Ceremony.GET));
      assertThrows(
          Invalid.class, () -> check("A".repeat(WebAuthn.MAX_FIELD_CHARS + 1), Ceremony.GET));
    }

    @Test
    void refusesClientDataThatIsNotAnObject() {
      assertThrows(Invalid.class, () -> check(raw("[]"), Ceremony.GET));
      assertThrows(Invalid.class, () -> check(raw("\"webauthn.get\""), Ceremony.GET));
    }

    @Test
    void refusesAnotherOriginOrANonStringOne() {
      for (String origin :
          List.of("\"https://evil.example\"", "1", "null", "[\"" + ORIGIN + "\"]")) {
        String json =
            "{\"type\":\"webauthn.get\",\"challenge\":\""
                + CHALLENGE
                + "\",\"origin\":"
                + origin
                + "}";
        assertThrows(Invalid.class, () -> check(raw(json), Ceremony.GET));
      }
    }

    @Test
    void refusesACrossOriginCeremonyByDefault() {
      for (String extra :
          List.of(
              ",\"crossOrigin\":true",
              ",\"crossOrigin\":1",
              ",\"crossOrigin\":\"yes\"",
              ",\"topOrigin\":\"https://top.example\"",
              ",\"crossOrigin\":true,\"topOrigin\":\"https://top.example\"")) {
        assertThrows(Invalid.class, () -> check(clientData("webauthn.get", extra), Ceremony.GET));
      }
      for (String extra :
          List.of(
              ",\"crossOrigin\":false",
              ",\"crossOrigin\":0",
              ",\"crossOrigin\":\"\"",
              ",\"crossOrigin\":null",
              ",\"topOrigin\":\"\"")) {
        assertDoesNotThrow(() -> check(clientData("webauthn.get", extra), Ceremony.GET), extra);
      }
    }

    @Test
    void acceptsACrossOriginCeremonyOnlyUnderAnAllowedTopOrigin() {
      Expected allowed = expected(List.of("https://top.example"));
      assertDoesNotThrow(() ->
          WebAuthn.checkClientData(
              clientData(
                  "webauthn.get", ",\"crossOrigin\":true,\"topOrigin\":\"https://top.example\""),
              Ceremony.GET,
              allowed));
      for (String extra :
          List.of(
              ",\"crossOrigin\":true",
              ",\"crossOrigin\":true,\"topOrigin\":\"https://other.example\"",
              ",\"topOrigin\":\"https://top.example\"",
              ",\"crossOrigin\":true,\"topOrigin\":1")) {
        assertThrows(
            Invalid.class,
            () ->
                WebAuthn.checkClientData(clientData("webauthn.get", extra), Ceremony.GET, allowed),
            extra);
      }
    }

    @Test
    void checksTheTokenBindingStatusEachCeremonyAccepts() {
      assertDoesNotThrow(() ->
          check(
              clientData("webauthn.create", ",\"tokenBinding\":{\"status\":\"not-supported\"}"),
              Ceremony.CREATE));
      assertThrows(
          Invalid.class,
          () ->
              check(
                  clientData("webauthn.get", ",\"tokenBinding\":{\"status\":\"not-supported\"}"),
                  Ceremony.GET));
      assertDoesNotThrow(() ->
          check(
              clientData("webauthn.get", ",\"tokenBinding\":{\"status\":\"notSupported\"}"),
              Ceremony.GET));
      assertThrows(
          Invalid.class,
          () -> check(clientData("webauthn.get", ",\"tokenBinding\":\"present\""), Ceremony.GET));
      assertThrows(
          Invalid.class,
          () -> check(clientData("webauthn.get", ",\"tokenBinding\":{}"), Ceremony.GET));
      assertDoesNotThrow(
          () -> check(clientData("webauthn.get", ",\"tokenBinding\":null"), Ceremony.GET));
    }
  }

  @Test
  void acceptsOnlyCanonicalUnpaddedBase64url() {
    assertTrue(WebAuthn.isCanonicalBase64url("AQID"));
    assertTrue(WebAuthn.isCanonicalBase64url("AQ"));
    assertFalse(WebAuthn.isCanonicalBase64url("AR"));
    assertFalse(WebAuthn.isCanonicalBase64url("AQ=="));
    assertFalse(WebAuthn.isCanonicalBase64url("A+/="));
    assertFalse(WebAuthn.isCanonicalBase64url("A"));
  }

  @Test
  void formatsTheAaguidAsAUuid() {
    byte[] aaguid = HEX.parseHex("adce000235bcc60a648b0b25f1f05503");
    assertEquals("adce0002-35bc-c60a-648b-0b25f1f05503", WebAuthn.formatAaguid(aaguid));
  }

  @Test
  void readsJavaScriptTruthiness() {
    assertFalse(WebAuthn.truthy(null));
    assertFalse(WebAuthn.truthy(0L));
    assertFalse(WebAuthn.truthy(BigInteger.ZERO));
    assertTrue(WebAuthn.truthy(BigInteger.TEN.pow(30)));
    assertFalse(WebAuthn.truthy(new java.math.BigDecimal("0.0")));
    assertTrue(WebAuthn.truthy(new java.math.BigDecimal("0.5")));
    assertTrue(WebAuthn.truthy(List.of()));
    assertTrue(WebAuthn.truthy(Map.of()));
  }

  @Nested
  class Registration {
    private WebAuthn.VerifiedRegistration register(byte[] authData, byte[] credentialId)
        throws Invalid {
      return register(authData, credentialId, PasskeyAlgorithm.DEFAULTS);
    }

    private WebAuthn.VerifiedRegistration register(
        byte[] authData, byte[] credentialId, List<PasskeyAlgorithm> allowed) throws Invalid {
      String id = Crypto.base64urlEncode(credentialId);
      return WebAuthn.verifyRegistration(
          new RegistrationInput(
              id,
              id,
              "public-key",
              clientData("webauthn.create", ""),
              attestationObject(authData),
              List.of("internal", "", "x".repeat(33), "hybrid")),
          expected(),
          allowed);
    }

    @Test
    void registersOnlyForThisRpIdWithUserPresence() throws Exception {
      byte[] cose = key(PasskeyAlgorithm.EDDSA).cose();
      WebAuthn.VerifiedRegistration verified =
          register(authData(RP_ID, 0x5D, 3, attestedTail(CREDENTIAL_ID, cose)), CREDENTIAL_ID);
      assertEquals(Crypto.base64urlEncode(CREDENTIAL_ID), verified.credentialId());
      assertArrayEquals(cose, verified.publicKey());
      assertEquals(3, verified.signCount());
      assertEquals(List.of("internal", "hybrid"), verified.transports());
      assertEquals("00000000-0000-0000-0000-000000000000", verified.aaguid());
      assertTrue(verified.multiDevice());
      assertTrue(verified.backedUp());
      assertTrue(verified.userVerified());
      assertThrows(
          Invalid.class,
          () ->
              register(
                  authData("other.example.com", 0x41, 0, attestedTail(CREDENTIAL_ID, cose)),
                  CREDENTIAL_ID));
      assertThrows(
          Invalid.class,
          () ->
              register(authData(RP_ID, 0x40, 0, attestedTail(CREDENTIAL_ID, cose)), CREDENTIAL_ID));
      assertThrows(
          Invalid.class, () -> register(authData(RP_ID, 0x01, 0, new byte[0]), CREDENTIAL_ID));
      assertThrows(
          Invalid.class,
          () ->
              register(authData(RP_ID, 0x51, 0, attestedTail(CREDENTIAL_ID, cose)), CREDENTIAL_ID));
    }

    @Test
    void registersCredentialIdsOf1To1023Bytes() throws Exception {
      byte[] cose = key(PasskeyAlgorithm.EDDSA).cose();
      for (int length : new int[] {1, 1023}) {
        byte[] id = new byte[length];
        assertDoesNotThrow(() -> register(authData(RP_ID, 0x41, 0, attestedTail(id, cose)), id));
      }
      byte[] tooLong = new byte[1024];
      assertThrows(
          Invalid.class,
          () -> register(authData(RP_ID, 0x41, 0, attestedTail(tooLong, cose)), tooLong));
      byte[] empty = new byte[0];
      String noId = Crypto.base64urlEncode(empty);
      assertThrows(
          Invalid.class,
          () ->
              WebAuthn.verifyRegistration(
                  new RegistrationInput(
                      noId,
                      noId,
                      "public-key",
                      clientData("webauthn.create", ""),
                      attestationObject(authData(RP_ID, 0x41, 0, attestedTail(empty, cose))),
                      List.of()),
                  expected(),
                  PasskeyAlgorithm.DEFAULTS));
    }

    @Test
    void refusesAnAlgorithmOutsideTheAllowedOnesAndAMismatchedId() throws Exception {
      byte[] cose = key(PasskeyAlgorithm.ES256).cose();
      byte[] data = authData(RP_ID, 0x41, 0, attestedTail(CREDENTIAL_ID, cose));
      assertThrows(
          Invalid.class, () -> register(data, CREDENTIAL_ID, List.of(PasskeyAlgorithm.EDDSA)));
      assertThrows(Invalid.class, () -> register(data, new byte[] {1, 2, 3}));
      String id = Crypto.base64urlEncode(CREDENTIAL_ID);
      for (String[] fields : new String[][] {{id, "other", "public-key"}, {id, id, "password"}}) {
        assertThrows(
            Invalid.class,
            () ->
                WebAuthn.verifyRegistration(
                    new RegistrationInput(
                        fields[0],
                        fields[1],
                        fields[2],
                        clientData("webauthn.create", ""),
                        attestationObject(data),
                        List.of()),
                    expected(),
                    PasskeyAlgorithm.DEFAULTS));
      }
    }

    @Test
    void ignoresAnUnrequestedAttestationButNeedsAWellFormedObject() throws Exception {
      byte[] cose = key(PasskeyAlgorithm.EDDSA).cose();
      byte[] data = authData(RP_ID, 0x41, 0, attestedTail(CREDENTIAL_ID, cose));
      String id = Crypto.base64urlEncode(CREDENTIAL_ID);
      Map<Object, Object> packed = new LinkedHashMap<>();
      packed.put("fmt", "packed");
      packed.put("attStmt", Map.of("alg", -7, "sig", new byte[] {1, 2, 3}));
      packed.put("authData", data);
      assertDoesNotThrow(() -> verify(id, CborEncoder.encode(packed)));
      Map<Object, Object> badFmt = new LinkedHashMap<>(packed);
      badFmt.put("fmt", 1);
      assertThrows(Invalid.class, () -> verify(id, CborEncoder.encode(badFmt)));
      Map<Object, Object> badStatement = new LinkedHashMap<>(packed);
      badStatement.put("attStmt", List.of());
      assertThrows(Invalid.class, () -> verify(id, CborEncoder.encode(badStatement)));
      Map<Object, Object> badData = new LinkedHashMap<>(packed);
      badData.put("authData", "text");
      assertThrows(Invalid.class, () -> verify(id, CborEncoder.encode(badData)));
      assertThrows(Invalid.class, () -> verify(id, new byte[] {(byte) 0xFF}));
    }

    private void verify(String id, byte[] attestation) throws Invalid {
      WebAuthn.verifyRegistration(
          new RegistrationInput(
              id,
              id,
              "public-key",
              clientData("webauthn.create", ""),
              Crypto.base64urlEncode(attestation),
              List.of()),
          expected(),
          PasskeyAlgorithm.DEFAULTS);
    }

    @Test
    void keepsAtMostEightTransports() throws Exception {
      byte[] cose = key(PasskeyAlgorithm.EDDSA).cose();
      String id = Crypto.base64urlEncode(CREDENTIAL_ID);
      List<String> many = List.of("a", "b", "c", "d", "e", "f", "g", "h", "i", "j");
      WebAuthn.VerifiedRegistration verified =
          WebAuthn.verifyRegistration(
              new RegistrationInput(
                  id,
                  id,
                  "public-key",
                  clientData("webauthn.create", ""),
                  attestationObject(authData(RP_ID, 0x41, 0, attestedTail(CREDENTIAL_ID, cose))),
                  many),
              expected(),
              PasskeyAlgorithm.DEFAULTS);
      assertEquals(many.subList(0, 8), verified.transports());
    }
  }

  @Nested
  class Assertion {
    private WebAuthn.VerifiedAssertion assertWith(
        TestKey key, byte[] authData, String clientData, byte[] storedKey) throws Exception {
      byte[] signed = Arrays.copyOf(authData, authData.length + 32);
      System.arraycopy(sha256(Crypto.base64urlDecode(clientData)), 0, signed, authData.length, 32);
      String id = Crypto.base64urlEncode(CREDENTIAL_ID);
      return WebAuthn.verifyAssertion(
          new AssertionInput(
              id,
              id,
              "public-key",
              clientData,
              Crypto.base64urlEncode(authData),
              Crypto.base64urlEncode(key.sign(signed))),
          expected(),
          storedKey);
    }

    @Test
    void verifiesAssertionsOnlyForThisRpIdWithUserPresence() throws Exception {
      for (PasskeyAlgorithm algorithm : PasskeyAlgorithm.DEFAULTS) {
        TestKey key = key(algorithm);
        WebAuthn.VerifiedAssertion verified =
            assertWith(
                key,
                authData(RP_ID, 0x0D, 9, new byte[0]),
                clientData("webauthn.get", ""),
                key.cose());
        assertEquals(9, verified.signCount());
        assertTrue(verified.multiDevice());
        assertFalse(verified.backedUp());
        assertTrue(verified.userVerified());
        assertThrows(
            Invalid.class,
            () ->
                assertWith(
                    key,
                    authData("other.example.com", 0x01, 0, new byte[0]),
                    clientData("webauthn.get", ""),
                    key.cose()));
        assertThrows(
            Invalid.class,
            () ->
                assertWith(
                    key,
                    authData(RP_ID, 0x04, 0, new byte[0]),
                    clientData("webauthn.get", ""),
                    key.cose()));
        assertThrows(
            Invalid.class,
            () ->
                assertWith(
                    key,
                    authData(RP_ID, 0x01, 0, new byte[0]),
                    clientData("webauthn.create", ""),
                    key.cose()));
      }
    }

    @Test
    void refusesASignatureByAnotherKeyAndBackedUpWithoutEligible() throws Exception {
      TestKey key = key(PasskeyAlgorithm.EDDSA);
      TestKey other = key(PasskeyAlgorithm.EDDSA);
      assertThrows(
          Invalid.class,
          () ->
              assertWith(
                  other,
                  authData(RP_ID, 0x01, 0, new byte[0]),
                  clientData("webauthn.get", ""),
                  key.cose()));
      assertThrows(
          Invalid.class,
          () ->
              assertWith(
                  key,
                  authData(RP_ID, 0x11, 0, new byte[0]),
                  clientData("webauthn.get", ""),
                  key.cose()));
      assertThrows(
          Invalid.class,
          () ->
              assertWith(
                  key,
                  authData(RP_ID, 0x01, 0, new byte[0]),
                  clientData("webauthn.get", ""),
                  new byte[] {0}));
    }

    @Test
    void verifiesAnMlDsaAssertionWhereTheJdkHasMlDsa() throws Exception {
      assumeTrue(PasskeyFixtures.mlDsaAvailable(), "ML-DSA needs JDK 24 or later");
      TestKey key = key(PasskeyAlgorithm.ML_DSA_65);
      assertEquals(
          0,
          assertWith(
                  key,
                  authData(RP_ID, 0x01, 0, new byte[0]),
                  clientData("webauthn.get", ""),
                  key.cose())
              .signCount());
    }
  }

  @Test
  void readsCborItemsStrictly() throws Exception {
    assertNull(Cbor.get(new Cbor.Text("x"), "a"));
    assertNull(Cbor.get(new Cbor.Text("x"), 1));
    assertNull(Cbor.asLong(new Cbor.Unsigned(-1)));
    assertNull(Cbor.asLong(new Cbor.Negative(-1)));
    assertNull(Cbor.asLong(new Cbor.Text("1")));
    assertEquals(-1L, Cbor.asLong(new Cbor.Negative(0)));
    String[] refusedMinimal = {
      "1817", // 23 in a one-byte head
      "1b0020000000000000", // above 2^53 - 1
      "f93c00", // a float
      "62c3a9", // non-ASCII text
    };
    for (String hex : refusedMinimal) {
      assertThrows(Cbor.CborException.class, () -> Cbor.decode(HEX.parseHex(hex), true), hex);
    }
    assertEquals(new Cbor.Unsigned(23), Cbor.decode(HEX.parseHex("1817"), false));
    assertEquals(new Cbor.FloatItem(0x3c00), Cbor.decode(HEX.parseHex("f93c00"), false));
    assertEquals(new Cbor.Text("é"), Cbor.decode(HEX.parseHex("62c3a9"), false));
    assertEquals(new Cbor.FloatItem(0x3f800000L), Cbor.decode(HEX.parseHex("fa3f800000"), false));
    assertEquals(
        new Cbor.FloatItem(0x3ff0000000000000L),
        Cbor.decode(HEX.parseHex("fb3ff0000000000000"), false));
    assertEquals(new Cbor.Bool(true), Cbor.decode(HEX.parseHex("f5"), true));
    assertEquals(new Cbor.Bool(false), Cbor.decode(HEX.parseHex("f4"), true));
    assertEquals(new Cbor.Simple(22), Cbor.decode(HEX.parseHex("f6"), true));
    assertEquals(new Cbor.Simple(23), Cbor.decode(HEX.parseHex("f7"), true));
    assertEquals(
        new Cbor.Array(List.of(new Cbor.Unsigned(1), new Cbor.Negative(0))),
        Cbor.decode(HEX.parseHex("8201" + "20"), true));
    String[] refusedAlways = {
      "5f", // indefinite byte string
      "1c", // reserved additional information
      "c0", // a tag
      "ff", // a break
      "f8", // unassigned simple value
      "a20101" + "0102", // duplicate key
      "a1f501", // a boolean map key
      "6280", // invalid UTF-8
      "62c3", // truncated
      "99ffff", // too many elements
      "0100", // trailing bytes
      "1a0001", // truncated argument
      "8".repeat(1) + "1" + "81".repeat(17) + "01", // nested too deeply
    };
    for (String hex : refusedAlways) {
      assertThrows(Cbor.CborException.class, () -> Cbor.decode(HEX.parseHex(hex), false), hex);
    }
    assertEquals(
        new Cbor.Unsigned(0xFFFF_FFFF_FFFF_FFFFL),
        Cbor.decode(HEX.parseHex("1bffffffffffffffff"), false));
    assertEquals(new Cbor.Unsigned(0x10000), Cbor.decode(HEX.parseHex("1a00010000"), true));
    assertEquals(new Cbor.Unsigned(0x100), Cbor.decode(HEX.parseHex("190100"), true));
  }
}
