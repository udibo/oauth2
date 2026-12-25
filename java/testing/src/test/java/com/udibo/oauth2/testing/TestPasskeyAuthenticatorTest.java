package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.identity.FinishPasskeyAuthentication;
import com.udibo.oauth2.identity.PasskeyAlgorithm;
import com.udibo.oauth2.identity.PasskeyAuthenticationOptions;
import com.udibo.oauth2.identity.PasskeyAuthenticationResponse;
import com.udibo.oauth2.identity.PasskeyCeremony;
import com.udibo.oauth2.identity.PasskeyRegistration;
import com.udibo.oauth2.identity.PasskeyRegistrationOptions;
import com.udibo.oauth2.identity.PasskeyRelyingParty;
import com.udibo.oauth2.identity.PasskeyService;
import com.udibo.oauth2.identity.PasskeyUser;
import com.udibo.oauth2.identity.PasskeyVerification;
import com.udibo.oauth2.identity.PasskeyVerifyFailureReason;
import com.udibo.oauth2.internal.Json;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class TestPasskeyAuthenticatorTest {
  private static final PasskeyRelyingParty RP =
      PasskeyRelyingParty.of("login.example.com", "Example", List.of("https://login.example.com"));

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final PasskeyService service =
      PasskeyService.builder(new MemoryPasskeyStore(), new MemoryPasskeyChallengeStore(clock))
          .clock(clock)
          .build();

  private PasskeyRegistration register(
      TestPasskeyAuthenticator authenticator, TestPasskeyAuthenticator.RegisterOptions overrides)
      throws Exception {
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        service.startRegistration(RP, PasskeyUser.of("user-1", "a@example.com"));
    return service.finishRegistration(
        RP,
        ceremony.ceremonyId(),
        "user-1",
        authenticator.register(ceremony.options(), overrides),
        "Key");
  }

  private PasskeyVerification signIn(
      TestPasskeyAuthenticator authenticator,
      TestPasskeyAuthenticator.AuthenticateOptions overrides)
      throws Exception {
    PasskeyCeremony<PasskeyAuthenticationOptions> ceremony = service.startAuthentication(RP, null);
    return service.finishAuthentication(
        RP,
        ceremony.ceremonyId(),
        authenticator.authenticate(ceremony.options(), overrides),
        new FinishPasskeyAuthentication(null, null));
  }

  private static Map<String, Object> clientData(String encoded) {
    return Json.parseObject(Crypto.base64urlDecode(encoded));
  }

  @Test
  void registersAndSignsInWithEachAlgorithm() throws Exception {
    for (PasskeyAlgorithm algorithm :
        List.of(PasskeyAlgorithm.ES256, PasskeyAlgorithm.EDDSA, PasskeyAlgorithm.RS256)) {
      TestPasskeyAuthenticator authenticator =
          TestPasskeyAuthenticator.builder("https://login.example.com")
              .algorithms(algorithm)
              .build();
      PasskeyRegistration.Registered registered =
          assertInstanceOf(
              PasskeyRegistration.Registered.class,
              register(authenticator, TestPasskeyAuthenticator.RegisterOptions.defaults()));
      assertTrue(registered.userVerified());
      assertEquals(algorithm, authenticator.credentials().get(0).algorithm());
      PasskeyVerification.Verified verified =
          assertInstanceOf(
              PasskeyVerification.Verified.class,
              signIn(authenticator, TestPasskeyAuthenticator.AuthenticateOptions.defaults()));
      assertEquals("user-1", verified.userId());
    }
  }

  @Test
  void recordsItsCredentials() throws Exception {
    TestPasskeyAuthenticator authenticator =
        TestPasskeyAuthenticator.builder("https://login.example.com").countSignatures(true).build();
    assertEquals(List.of(), authenticator.credentials());
    register(authenticator, TestPasskeyAuthenticator.RegisterOptions.defaults());
    TestPasskeyAuthenticator.Credential credential = authenticator.credentials().get(0);
    assertEquals("login.example.com", credential.rpId());
    assertEquals(
        Crypto.base64urlEncode("user-1".getBytes(StandardCharsets.UTF_8)), credential.userHandle());
    assertEquals(1, credential.signCount());
    signIn(authenticator, TestPasskeyAuthenticator.AuthenticateOptions.defaults());
    assertEquals(2, authenticator.credentials().get(0).signCount());
  }

  @Test
  void refusesWhenItSupportsNoRequestedAlgorithm() throws Exception {
    TestPasskeyAuthenticator authenticator =
        TestPasskeyAuthenticator.builder("https://login.example.com")
            .algorithms(PasskeyAlgorithm.ML_DSA_44)
            .build();
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        service.startRegistration(RP, PasskeyUser.of("user-1", "a@example.com"));
    assertEquals(
        "the test authenticator supports none of the requested algorithms",
        assertThrows(IllegalStateException.class, () -> authenticator.register(ceremony.options()))
            .getMessage());
  }

  @Test
  void reportsTheOverriddenOriginAndCrossOriginFields() throws Exception {
    TestPasskeyAuthenticator authenticator =
        TestPasskeyAuthenticator.builder("https://login.example.com").build();
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        service.startRegistration(RP, PasskeyUser.of("user-1", "a@example.com"));
    Map<String, Object> plain =
        clientData(authenticator.register(ceremony.options()).clientDataJson());
    assertEquals("webauthn.create", plain.get("type"));
    assertEquals(false, plain.get("crossOrigin"));
    assertFalse(plain.containsKey("topOrigin"));
    Map<String, Object> framed =
        clientData(
            authenticator
                .register(
                    ceremony.options(),
                    TestPasskeyAuthenticator.RegisterOptions.defaults()
                        .origin("https://evil.\"example\"")
                        .topOrigin("https://top.example"))
                .clientDataJson());
    assertEquals("https://evil.\"example\"", framed.get("origin"));
    assertEquals(true, framed.get("crossOrigin"));
    assertEquals("https://top.example", framed.get("topOrigin"));
    Map<String, Object> forced =
        clientData(
            authenticator
                .register(
                    ceremony.options(),
                    TestPasskeyAuthenticator.RegisterOptions.defaults()
                        .topOrigin("https://top.example")
                        .crossOrigin(false))
                .clientDataJson());
    assertEquals(false, forced.get("crossOrigin"));
  }

  @Test
  void letsTheServiceRefuseAPhishingOrigin() throws Exception {
    TestPasskeyAuthenticator authenticator =
        TestPasskeyAuthenticator.builder("https://login.example.com").build();
    register(authenticator, TestPasskeyAuthenticator.RegisterOptions.defaults());
    PasskeyVerification refused =
        signIn(
            authenticator,
            TestPasskeyAuthenticator.AuthenticateOptions.defaults().origin("https://evil.example"));
    assertEquals(new PasskeyVerification.Failed(PasskeyVerifyFailureReason.INVALID), refused);
    assertInstanceOf(
        PasskeyRegistration.Failed.class,
        register(
            authenticator,
            TestPasskeyAuthenticator.RegisterOptions.defaults().origin("https://evil.example")));
    assertInstanceOf(
        PasskeyRegistration.Failed.class,
        register(
            authenticator, TestPasskeyAuthenticator.RegisterOptions.defaults().coseAlgorithm(-8)));
    assertInstanceOf(
        PasskeyRegistration.Failed.class,
        register(
            authenticator,
            TestPasskeyAuthenticator.RegisterOptions.defaults()
                .algorithm(PasskeyAlgorithm.ML_DSA_44)
                .coseAlgorithm(-7)));
  }

  @Test
  void sendsAnAttestationStatementWhenAsked() throws Exception {
    TestPasskeyAuthenticator authenticator =
        TestPasskeyAuthenticator.builder("https://login.example.com").build();
    PasskeyRegistration result =
        register(
            authenticator,
            TestPasskeyAuthenticator.RegisterOptions.defaults()
                .attestation(
                    new TestPasskeyAuthenticator.Attestation(
                        "packed", Map.of("alg", -7L, "sig", new byte[] {1, 2}, "x5c", List.of()))));
    assertInstanceOf(PasskeyRegistration.Registered.class, result);
    assertThrows(
        IllegalArgumentException.class,
        () ->
            register(
                authenticator,
                TestPasskeyAuthenticator.RegisterOptions.defaults()
                    .attestation(
                        new TestPasskeyAuthenticator.Attestation("packed", Map.of("x", 1.5)))));
  }

  @Test
  void appliesPerAssertionOverrides() throws Exception {
    TestPasskeyAuthenticator authenticator =
        TestPasskeyAuthenticator.builder("https://login.example.com")
            .userVerified(false)
            .synced(false)
            .build();
    register(authenticator, TestPasskeyAuthenticator.RegisterOptions.defaults());
    register(authenticator, TestPasskeyAuthenticator.RegisterOptions.defaults());
    String second = authenticator.credentials().get(1).credentialId();
    PasskeyCeremony<PasskeyAuthenticationOptions> ceremony = service.startAuthentication(RP, null);
    PasskeyAuthenticationResponse response =
        authenticator.authenticate(
            ceremony.options(),
            TestPasskeyAuthenticator.AuthenticateOptions.defaults()
                .credentialId(second)
                .userVerified(true)
                .synced(true)
                .signCount(7)
                .topOrigin("https://top.example")
                .crossOrigin(true));
    assertEquals(second, response.id());
    byte[] data = Crypto.base64urlDecode(response.authenticatorData());
    assertEquals(0x1D, data[32] & 0xFF);
    assertEquals(7, data[36]);
    assertThrows(
        IllegalStateException.class,
        () ->
            authenticator.authenticate(
                ceremony.options(),
                TestPasskeyAuthenticator.AuthenticateOptions.defaults().credentialId("nope")));
    PasskeyAuthenticationOptions otherRp =
        new PasskeyAuthenticationOptions(
            "other.example",
            ceremony.options().challenge(),
            null,
            ceremony.options().timeout(),
            ceremony.options().userVerification());
    assertThrows(IllegalStateException.class, () -> authenticator.authenticate(otherRp));
  }

  @Test
  void createsMlDsaPasskeysWhereTheJdkCan() throws Exception {
    TestPasskeyAuthenticator authenticator =
        TestPasskeyAuthenticator.builder("https://login.example.com")
            .algorithms(PasskeyAlgorithm.ML_DSA_65)
            .build();
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        service.startRegistration(RP, PasskeyUser.of("user-1", "a@example.com"));
    try {
      authenticator.register(
          ceremony.options(),
          TestPasskeyAuthenticator.RegisterOptions.defaults()
              .algorithm(PasskeyAlgorithm.ML_DSA_65));
    } catch (IllegalStateException e) {
      assertTrue(e.getMessage().startsWith("this JDK cannot create ML-DSA-65 keys"));
      return;
    }
    assertEquals(PasskeyAlgorithm.ML_DSA_65, authenticator.credentials().get(0).algorithm());
  }
}
