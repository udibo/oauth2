package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.identity.DefaultRateLimiter;
import com.udibo.oauth2.identity.FinishPasskeyAuthentication;
import com.udibo.oauth2.identity.IdentityErrorCode;
import com.udibo.oauth2.identity.IdentityEvent;
import com.udibo.oauth2.identity.IdentityException;
import com.udibo.oauth2.identity.MemoryRateLimitStore;
import com.udibo.oauth2.identity.Passkey;
import com.udibo.oauth2.identity.PasskeyAlgorithm;
import com.udibo.oauth2.identity.PasskeyAuthenticationOptions;
import com.udibo.oauth2.identity.PasskeyAuthenticationResponse;
import com.udibo.oauth2.identity.PasskeyCeremony;
import com.udibo.oauth2.identity.PasskeyRegistration;
import com.udibo.oauth2.identity.PasskeyRegistrationFailureReason;
import com.udibo.oauth2.identity.PasskeyRegistrationOptions;
import com.udibo.oauth2.identity.PasskeyRegistrationResponse;
import com.udibo.oauth2.identity.PasskeyRelyingParty;
import com.udibo.oauth2.identity.PasskeyService;
import com.udibo.oauth2.identity.PasskeyUser;
import com.udibo.oauth2.identity.PasskeyUserVerification;
import com.udibo.oauth2.identity.PasskeyVerification;
import com.udibo.oauth2.identity.PasskeyVerifyFailureReason;
import com.udibo.oauth2.identity.ProtectionMode;
import com.udibo.oauth2.identity.RateLimitResult;
import com.udibo.oauth2.identity.RateLimiter;
import com.udibo.oauth2.internal.Json;
import java.nio.charset.StandardCharsets;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class PasskeyServiceTest {
  private static final String USER = "user-1";
  private static final String OTHER = "user-2";
  private static final PasskeyRelyingParty RP =
      PasskeyRelyingParty.of("login.example.com", "Example", List.of("https://login.example.com"));
  private static final PasskeyRelyingParty OTHER_RP =
      PasskeyRelyingParty.of("other.example.com", "Other", List.of("https://other.example.com"));

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryPasskeyStore store = new MemoryPasskeyStore();
  private final MemoryPasskeyChallengeStore challenges = new MemoryPasskeyChallengeStore(clock);
  private final List<IdentityEvent> events = new ArrayList<>();
  private final TestAuthenticator authenticator = new TestAuthenticator();

  private PasskeyService.Builder builder() {
    return PasskeyService.builder(store, challenges).clock(clock).onEvent(events::add);
  }

  private Passkey register(PasskeyService service, String userId, PasskeyRelyingParty rp)
      throws Exception {
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        service.startRegistration(rp, PasskeyUser.of(userId, userId + "@example.com"));
    String origin = authenticator.origin;
    authenticator.origin = rp.origins().get(0);
    PasskeyRegistrationResponse response = authenticator.register(ceremony.options());
    authenticator.origin = origin;
    PasskeyRegistration result =
        service.finishRegistration(rp, ceremony.ceremonyId(), userId, response, "My key");
    return assertInstanceOf(PasskeyRegistration.Registered.class, result).passkey();
  }

  private Passkey register(PasskeyService service) throws Exception {
    return register(service, USER, RP);
  }

  private PasskeyVerification signIn(PasskeyService service, FinishPasskeyAuthentication options)
      throws Exception {
    PasskeyCeremony<PasskeyAuthenticationOptions> ceremony =
        service.startAuthentication(RP, options.userId());
    return service.finishAuthentication(
        RP, ceremony.ceremonyId(), authenticator.authenticate(ceremony.options()), options);
  }

  private IdentityEvent last() {
    return events.get(events.size() - 1);
  }

  // Registration

  @Test
  void asksForADiscoverableCredentialWithoutAttestationAndStoresIt() throws Exception {
    PasskeyService service = builder().build();
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        service.startRegistration(RP, new PasskeyUser(USER, "a@example.com", "Ada"));
    PasskeyRegistrationOptions options = ceremony.options();
    assertEquals(RP.id(), options.rpId());
    assertEquals(
        Crypto.base64urlEncode(USER.getBytes(StandardCharsets.UTF_8)), options.userHandle());
    assertEquals("Ada", options.userDisplayName());
    Map<?, ?> json = (Map<?, ?>) Json.parse(options.toJson());
    assertEquals("none", json.get("attestation"));
    assertEquals(300_000L, json.get("timeout"));
    assertEquals(
        Map.of(
            "residentKey", "required", "requireResidentKey", true, "userVerification", "preferred"),
        json.get("authenticatorSelection"));
    assertEquals(Map.of("credProps", true), json.get("extensions"));
    assertEquals(List.of(), json.get("hints"));
    assertEquals(List.of(), json.get("excludeCredentials"));
    assertEquals(Map.of("name", "Example", "id", "login.example.com"), json.get("rp"));
    assertEquals(
        Map.of("id", options.userHandle(), "name", "a@example.com", "displayName", "Ada"),
        json.get("user"));
    assertEquals(
        List.of(
            Map.of("alg", -8L, "type", "public-key"),
            Map.of("alg", -7L, "type", "public-key"),
            Map.of("alg", -257L, "type", "public-key")),
        json.get("pubKeyCredParams"));

    PasskeyRegistrationResponse response = authenticator.register(options);
    PasskeyRegistration result =
        service.finishRegistration(RP, ceremony.ceremonyId(), USER, response);
    PasskeyRegistration.Registered registered =
        assertInstanceOf(PasskeyRegistration.Registered.class, result);
    assertTrue(registered.userVerified());
    Passkey passkey = registered.passkey();
    assertEquals("Passkey", passkey.name());
    assertEquals(response.id(), passkey.credentialId());
    assertEquals(List.of("internal", "hybrid"), passkey.transports());
    assertTrue(passkey.multiDevice());
    assertTrue(passkey.backedUp());
    assertEquals(clock.instant(), passkey.createdAt());
    assertEquals(List.of(passkey), service.listPasskeys(USER, null));
    assertEquals(new IdentityEvent.PasskeyRegistered(USER, passkey.credentialId(), true), last());
  }

  @Test
  void displayNameDefaultsToTheAccountName() throws Exception {
    PasskeyService service = builder().build();
    PasskeyRegistrationOptions options =
        service.startRegistration(RP, PasskeyUser.of(USER, "a@example.com")).options();
    assertEquals("a@example.com", options.userDisplayName());
  }

  @Test
  void cutsALongNameAt64CodePointsWithoutSplittingOne() throws Exception {
    PasskeyService service = builder().build();
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        service.startRegistration(RP, PasskeyUser.of(USER, "a"));
    String name = "  " + "😀".repeat(70) + "  ";
    Passkey passkey =
        assertInstanceOf(
                PasskeyRegistration.Registered.class,
                service.finishRegistration(
                    RP,
                    ceremony.ceremonyId(),
                    USER,
                    authenticator.register(ceremony.options()),
                    name))
            .passkey();
    assertEquals("😀".repeat(64), passkey.name());
  }

  @Test
  void recordsASecurityKeyAsBoundToOneDevice() throws Exception {
    authenticator.multiDevice = false;
    authenticator.userVerification = false;
    PasskeyService service = builder().build();
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        service.startRegistration(RP, PasskeyUser.of(USER, "a"));
    PasskeyRegistration.Registered registered =
        assertInstanceOf(
            PasskeyRegistration.Registered.class,
            service.finishRegistration(
                RP, ceremony.ceremonyId(), USER, authenticator.register(ceremony.options())));
    assertFalse(registered.userVerified());
    assertFalse(registered.passkey().multiDevice());
    assertFalse(registered.passkey().backedUp());
  }

  @Test
  void excludesTheUsersExistingPasskeysUnderTheSameRelyingParty() throws Exception {
    PasskeyService service = builder().build();
    Passkey mine = register(service);
    register(service, USER, OTHER_RP);
    register(service, OTHER, RP);
    PasskeyRegistrationOptions options =
        service.startRegistration(RP, PasskeyUser.of(USER, "a")).options();
    assertEquals(1, options.excludeCredentials().size());
    assertEquals(mine.credentialId(), options.excludeCredentials().get(0).id());
    Map<?, ?> json = (Map<?, ?>) Json.parse(options.toJson());
    assertEquals(
        List.of(
            Map.of(
                "id",
                mine.credentialId(),
                "type",
                "public-key",
                "transports",
                List.of("internal", "hybrid"))),
        json.get("excludeCredentials"));
  }

  @Test
  void spendsTheChallengeSoACeremonyCannotBeFinishedTwice() throws Exception {
    PasskeyService service = builder().build();
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        service.startRegistration(RP, PasskeyUser.of(USER, "a"));
    PasskeyRegistrationResponse response = authenticator.register(ceremony.options());
    assertInstanceOf(
        PasskeyRegistration.Registered.class,
        service.finishRegistration(RP, ceremony.ceremonyId(), USER, response));
    assertEquals(
        new PasskeyRegistration.Failed(PasskeyRegistrationFailureReason.EXPIRED_CHALLENGE),
        service.finishRegistration(RP, ceremony.ceremonyId(), USER, response));
    assertEquals(
        new IdentityEvent.PasskeyRegistrationFailed(
            USER, PasskeyRegistrationFailureReason.EXPIRED_CHALLENGE),
        last());
    assertEquals(
        new PasskeyRegistration.Failed(PasskeyRegistrationFailureReason.EXPIRED_CHALLENGE),
        service.finishRegistration(RP, "", USER, response));
  }

  @Test
  void refusesACeremonyFinishedForADifferentUserOrRelyingParty() throws Exception {
    PasskeyService service = builder().build();
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        service.startRegistration(RP, PasskeyUser.of(USER, "a"));
    PasskeyRegistrationResponse response = authenticator.register(ceremony.options());
    assertEquals(
        new PasskeyRegistration.Failed(PasskeyRegistrationFailureReason.INVALID),
        service.finishRegistration(RP, ceremony.ceremonyId(), OTHER, response));
    ceremony = service.startRegistration(RP, PasskeyUser.of(USER, "a"));
    assertEquals(
        new PasskeyRegistration.Failed(PasskeyRegistrationFailureReason.INVALID),
        service.finishRegistration(
            OTHER_RP, ceremony.ceremonyId(), USER, authenticator.register(ceremony.options())));
  }

  @Test
  void refusesAResponseCreatedOnAnotherOrigin() throws Exception {
    PasskeyService service = builder().build();
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        service.startRegistration(RP, PasskeyUser.of(USER, "a"));
    authenticator.origin = "https://login.example.com.evil.test";
    assertEquals(
        new PasskeyRegistration.Failed(PasskeyRegistrationFailureReason.INVALID),
        service.finishRegistration(
            RP, ceremony.ceremonyId(), USER, authenticator.register(ceremony.options())));
    assertTrue(store.listPasskeys(USER, null).isEmpty());
  }

  @Test
  void refusesAnAttestationObjectThatIsNotWellFormed() throws Exception {
    PasskeyService service = builder().build();
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        service.startRegistration(RP, PasskeyUser.of(USER, "a"));
    PasskeyRegistrationResponse good = authenticator.register(ceremony.options());
    PasskeyRegistrationResponse bad =
        new PasskeyRegistrationResponse(
            good.id(), good.rawId(), good.type(), good.clientDataJson(), "AAAA", List.of(), null);
    assertEquals(
        new PasskeyRegistration.Failed(PasskeyRegistrationFailureReason.INVALID),
        service.finishRegistration(RP, ceremony.ceremonyId(), USER, bad));
  }

  @Test
  void refusesAChallengeThatHasExpired() throws Exception {
    PasskeyService service = builder().challengeTtl(Duration.ofMinutes(1)).build();
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        service.startRegistration(RP, PasskeyUser.of(USER, "a"));
    assertEquals(Duration.ofMinutes(1), ceremony.options().timeout());
    clock.advance(Duration.ofMinutes(1));
    assertEquals(
        new PasskeyRegistration.Failed(PasskeyRegistrationFailureReason.EXPIRED_CHALLENGE),
        service.finishRegistration(
            RP, ceremony.ceremonyId(), USER, authenticator.register(ceremony.options())));
  }

  @Test
  void stopsAtThePerUserLimitBeforeAndAfterTheBrowserStep() throws Exception {
    PasskeyService service = builder().maxPasskeysPerUser(1).build();
    assertEquals(1, service.maxPasskeysPerUser());
    PasskeyCeremony<PasskeyRegistrationOptions> first =
        service.startRegistration(RP, PasskeyUser.of(USER, "a"));
    PasskeyCeremony<PasskeyRegistrationOptions> second =
        service.startRegistration(RP, PasskeyUser.of(USER, "a"));
    assertInstanceOf(
        PasskeyRegistration.Registered.class,
        service.finishRegistration(
            RP, first.ceremonyId(), USER, authenticator.register(first.options())));
    assertEquals(
        new PasskeyRegistration.Failed(PasskeyRegistrationFailureReason.LIMIT_REACHED),
        service.finishRegistration(
            RP, second.ceremonyId(), USER, authenticator.register(second.options())));
    IdentityException error =
        assertThrows(
            IdentityException.class,
            () -> service.startRegistration(RP, PasskeyUser.of(USER, "a")));
    assertEquals(IdentityErrorCode.PASSKEY_LIMIT_REACHED, error.code());
  }

  @Test
  void refusesADuplicateCredential() throws Exception {
    PasskeyService service = builder().build();
    PasskeyCeremony<PasskeyRegistrationOptions> first =
        service.startRegistration(RP, PasskeyUser.of(USER, "a"));
    PasskeyRegistrationResponse response = authenticator.register(first.options());
    service.finishRegistration(RP, first.ceremonyId(), USER, response);
    PasskeyCeremony<PasskeyRegistrationOptions> second =
        service.startRegistration(RP, PasskeyUser.of(USER, "a"));
    String clientData = authenticator.clientData("webauthn.create", second.options().challenge());
    PasskeyRegistrationResponse again =
        new PasskeyRegistrationResponse(
            response.id(),
            response.rawId(),
            response.type(),
            clientData,
            response.attestationObject(),
            response.transports(),
            null);
    assertEquals(
        new PasskeyRegistration.Failed(PasskeyRegistrationFailureReason.DUPLICATE),
        service.finishRegistration(RP, second.ceremonyId(), USER, again));
  }

  @Test
  void refusesAnAuthenticationCeremonysChallengeForRegistration() throws Exception {
    PasskeyService service = builder().build();
    register(service);
    PasskeyCeremony<PasskeyAuthenticationOptions> signIn = service.startAuthentication(RP, USER);
    PasskeyRegistrationOptions options =
        service.startRegistration(RP, PasskeyUser.of(USER, "a")).options();
    assertEquals(
        new PasskeyRegistration.Failed(PasskeyRegistrationFailureReason.INVALID),
        service.finishRegistration(RP, signIn.ceremonyId(), USER, authenticator.register(options)));
  }

  @Test
  void requiredUserVerificationRefusesAPasskeyWithoutIt() throws Exception {
    PasskeyService service = builder().userVerification(PasskeyUserVerification.REQUIRED).build();
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        service.startRegistration(RP, PasskeyUser.of(USER, "a"));
    Map<?, ?> json = (Map<?, ?>) Json.parse(ceremony.options().toJson());
    assertEquals(
        "required", ((Map<?, ?>) json.get("authenticatorSelection")).get("userVerification"));
    authenticator.userVerification = false;
    assertEquals(
        new PasskeyRegistration.Failed(PasskeyRegistrationFailureReason.INVALID),
        service.finishRegistration(
            RP, ceremony.ceremonyId(), USER, authenticator.register(ceremony.options())));

    authenticator.credentials.clear();
    authenticator.userVerification = true;
    register(service);
    authenticator.userVerification = false;
    PasskeyCeremony<PasskeyAuthenticationOptions> signIn = service.startAuthentication(RP);
    assertEquals(
        "required", ((Map<?, ?>) Json.parse(signIn.options().toJson())).get("userVerification"));
    assertEquals(
        new PasskeyVerification.Failed(PasskeyVerifyFailureReason.INVALID),
        service.finishAuthentication(
            RP, signIn.ceremonyId(), authenticator.authenticate(signIn.options())));
  }

  // Authentication

  @Test
  void signsInWithoutAnIdentifierAndReportsUserVerification() throws Exception {
    PasskeyService service = builder().build();
    Passkey passkey = register(service);
    PasskeyCeremony<PasskeyAuthenticationOptions> ceremony = service.startAuthentication(RP);
    assertTrue(ceremony.options().allowed().isEmpty());
    Map<?, ?> json = (Map<?, ?>) Json.parse(ceremony.options().toJson());
    assertFalse(json.containsKey("allowCredentials"));
    assertEquals("login.example.com", json.get("rpId"));
    assertEquals(300_000L, json.get("timeout"));
    assertEquals("preferred", json.get("userVerification"));
    clock.advance(Duration.ofSeconds(5));
    PasskeyVerification.Verified verified =
        assertInstanceOf(
            PasskeyVerification.Verified.class,
            service.finishAuthentication(
                RP, ceremony.ceremonyId(), authenticator.authenticate(ceremony.options())));
    assertEquals(USER, verified.userId());
    assertTrue(verified.userVerified());
    assertEquals(clock.instant(), verified.passkey().lastUsedAt().orElseThrow());
    assertEquals(
        clock.instant(),
        store.findPasskey(passkey.credentialId()).orElseThrow().lastUsedAt().orElseThrow());
    assertEquals(
        new IdentityEvent.PasskeyVerifySucceeded(USER, passkey.credentialId(), true), last());
    assertEquals("pop", PasskeyService.AMR);
  }

  @Test
  void reportsAPasskeyUsedWithoutUserVerification() throws Exception {
    PasskeyService service = builder().build();
    register(service);
    authenticator.userVerification = false;
    PasskeyVerification.Verified verified =
        assertInstanceOf(
            PasskeyVerification.Verified.class, signIn(service, FinishPasskeyAuthentication.NONE));
    assertFalse(verified.userVerified());
  }

  @Test
  void refusesAnAssertionMadeForALookalikeOrigin() throws Exception {
    PasskeyService service = builder().build();
    Passkey passkey = register(service);
    authenticator.origin = "https://login.example.com.evil.test";
    assertEquals(
        new PasskeyVerification.Failed(PasskeyVerifyFailureReason.INVALID),
        signIn(service, FinishPasskeyAuthentication.NONE));
    assertEquals(
        new IdentityEvent.PasskeyVerifyFailed(
            PasskeyVerifyFailureReason.INVALID, USER, passkey.credentialId()),
        last());
  }

  @Test
  void refusesAPasskeyRegisteredUnderAnotherRelyingParty() throws Exception {
    PasskeyService service = builder().build();
    Passkey other = register(service, USER, OTHER_RP);
    PasskeyCeremony<PasskeyAuthenticationOptions> ceremony = service.startAuthentication(RP);
    PasskeyAuthenticationResponse response =
        authenticator.authenticate(ceremony.options(), authenticator.credentials.get(0));
    assertEquals(
        new PasskeyVerification.Failed(PasskeyVerifyFailureReason.UNKNOWN_PASSKEY),
        service.finishAuthentication(RP, ceremony.ceremonyId(), response));
    assertEquals(
        new IdentityEvent.PasskeyVerifyFailed(
            PasskeyVerifyFailureReason.UNKNOWN_PASSKEY, null, other.credentialId()),
        last());
  }

  @Test
  void refusesAnUnknownCredential() throws Exception {
    PasskeyService service = builder().build();
    register(service);
    store.removePasskey(USER, authenticator.credentials.get(0).id);
    assertEquals(
        new PasskeyVerification.Failed(PasskeyVerifyFailureReason.UNKNOWN_PASSKEY),
        signIn(service, FinishPasskeyAuthentication.NONE));
  }

  @Test
  void spendsTheChallengeSoAnAssertionCannotBeReplayed() throws Exception {
    PasskeyService service = builder().build();
    register(service);
    PasskeyCeremony<PasskeyAuthenticationOptions> ceremony = service.startAuthentication(RP);
    PasskeyAuthenticationResponse response = authenticator.authenticate(ceremony.options());
    assertInstanceOf(
        PasskeyVerification.Verified.class,
        service.finishAuthentication(RP, ceremony.ceremonyId(), response));
    assertEquals(
        new PasskeyVerification.Failed(PasskeyVerifyFailureReason.EXPIRED_CHALLENGE),
        service.finishAuthentication(RP, ceremony.ceremonyId(), response));
  }

  @Test
  void refusesAnAssertionWhoseSignatureDoesNotVerify() throws Exception {
    PasskeyService service = builder().build();
    register(service);
    PasskeyCeremony<PasskeyAuthenticationOptions> ceremony = service.startAuthentication(RP);
    PasskeyAuthenticationResponse good = authenticator.authenticate(ceremony.options());
    PasskeyAuthenticationResponse bad =
        new PasskeyAuthenticationResponse(
            good.id(),
            good.rawId(),
            good.type(),
            good.clientDataJson(),
            good.authenticatorData(),
            Crypto.base64urlEncode(new byte[64]),
            good.userHandle(),
            null);
    assertEquals(
        new PasskeyVerification.Failed(PasskeyVerifyFailureReason.INVALID),
        service.finishAuthentication(RP, ceremony.ceremonyId(), bad));
  }

  @Test
  void refusesAnAssertionSignedOverADifferentChallenge() throws Exception {
    PasskeyService service = builder().build();
    register(service);
    PasskeyCeremony<PasskeyAuthenticationOptions> first = service.startAuthentication(RP);
    PasskeyCeremony<PasskeyAuthenticationOptions> second = service.startAuthentication(RP);
    assertEquals(
        new PasskeyVerification.Failed(PasskeyVerifyFailureReason.INVALID),
        service.finishAuthentication(
            RP, second.ceremonyId(), authenticator.authenticate(first.options())));
  }

  @Test
  void refusesARegistrationCeremonysChallengeForSignIn() throws Exception {
    PasskeyService service = builder().build();
    register(service);
    PasskeyCeremony<PasskeyRegistrationOptions> registration =
        service.startRegistration(RP, PasskeyUser.of(USER, "a"));
    PasskeyAuthenticationOptions options = service.startAuthentication(RP).options();
    assertEquals(
        new PasskeyVerification.Failed(PasskeyVerifyFailureReason.INVALID),
        service.finishAuthentication(
            RP, registration.ceremonyId(), authenticator.authenticate(options)));
    PasskeyCeremony<PasskeyAuthenticationOptions> ceremony = service.startAuthentication(RP);
    assertEquals(
        new PasskeyVerification.Failed(PasskeyVerifyFailureReason.INVALID),
        service.finishAuthentication(
            OTHER_RP, ceremony.ceremonyId(), authenticator.authenticate(ceremony.options())));
  }

  @Test
  void listsOnlyTheBoundUsersPasskeysForASecondFactor() throws Exception {
    PasskeyService service = builder().build();
    Passkey mine = register(service);
    register(service, OTHER, RP);
    PasskeyCeremony<PasskeyAuthenticationOptions> ceremony = service.startAuthentication(RP, USER);
    assertEquals(
        List.of(mine.credentialId()),
        ceremony.options().allowed().orElseThrow().stream().map(d -> d.id()).toList());
    Map<?, ?> json = (Map<?, ?>) Json.parse(ceremony.options().toJson());
    assertEquals(1, ((List<?>) json.get("allowCredentials")).size());
    assertInstanceOf(
        PasskeyVerification.Verified.class,
        service.finishAuthentication(
            RP,
            ceremony.ceremonyId(),
            authenticator.authenticate(ceremony.options()),
            FinishPasskeyAuthentication.forUser(USER)));
  }

  @Test
  void refusesAnotherAccountsPasskeyOnAnUnboundCeremonyWhenAUserIsExpected() throws Exception {
    PasskeyService service = builder().build();
    register(service, OTHER, RP);
    PasskeyCeremony<PasskeyAuthenticationOptions> ceremony = service.startAuthentication(RP);
    assertEquals(
        new PasskeyVerification.Failed(PasskeyVerifyFailureReason.INVALID),
        service.finishAuthentication(
            RP,
            ceremony.ceremonyId(),
            authenticator.authenticate(ceremony.options()),
            FinishPasskeyAuthentication.forUser(USER)));
    IdentityEvent.PasskeyVerifyFailed failed =
        assertInstanceOf(IdentityEvent.PasskeyVerifyFailed.class, last());
    assertEquals(USER, failed.userId());
  }

  @Test
  void namesTheBoundUserNotTheCredentialsOwnerWhenTheWrongPasskeyAnswers() throws Exception {
    PasskeyService service = builder().build();
    register(service, USER, RP);
    register(service, OTHER, RP);
    PasskeyCeremony<PasskeyAuthenticationOptions> ceremony = service.startAuthentication(RP, USER);
    PasskeyAuthenticationResponse response =
        authenticator.authenticate(ceremony.options(), authenticator.credentials.get(1));
    assertEquals(
        new PasskeyVerification.Failed(PasskeyVerifyFailureReason.INVALID),
        service.finishAuthentication(RP, ceremony.ceremonyId(), response));
    IdentityEvent.PasskeyVerifyFailed failed =
        assertInstanceOf(IdentityEvent.PasskeyVerifyFailed.class, last());
    assertEquals(USER, failed.userId());
  }

  @Test
  void refusesASecondFactorCeremonyForAUserWithNoPasskey() throws Exception {
    PasskeyService service = builder().build();
    register(service, USER, OTHER_RP);
    IdentityException error =
        assertThrows(IdentityException.class, () -> service.startAuthentication(RP, USER));
    assertEquals(IdentityErrorCode.PASSKEY_NOT_REGISTERED, error.code());
  }

  @Test
  void checksTheUserHandle() throws Exception {
    PasskeyService service = builder().build();
    register(service);
    for (PasskeyAuthenticationResponse.UserHandle handle :
        List.of(
            PasskeyAuthenticationResponse.UserHandle.ABSENT,
            new PasskeyAuthenticationResponse.UserHandle.Present(""))) {
      PasskeyCeremony<PasskeyAuthenticationOptions> ceremony = service.startAuthentication(RP);
      assertInstanceOf(
          PasskeyVerification.Verified.class,
          service.finishAuthentication(
              RP,
              ceremony.ceremonyId(),
              withUserHandle(authenticator.authenticate(ceremony.options()), handle)));
    }
    for (PasskeyAuthenticationResponse.UserHandle handle :
        List.of(
            PasskeyAuthenticationResponse.UserHandle.NULL,
            new PasskeyAuthenticationResponse.UserHandle.Present(
                Crypto.base64urlEncode(OTHER.getBytes(StandardCharsets.UTF_8))))) {
      PasskeyCeremony<PasskeyAuthenticationOptions> ceremony = service.startAuthentication(RP);
      assertEquals(
          new PasskeyVerification.Failed(PasskeyVerifyFailureReason.INVALID),
          service.finishAuthentication(
              RP,
              ceremony.ceremonyId(),
              withUserHandle(authenticator.authenticate(ceremony.options()), handle)));
    }
  }

  private static PasskeyAuthenticationResponse withUserHandle(
      PasskeyAuthenticationResponse response, PasskeyAuthenticationResponse.UserHandle handle) {
    return new PasskeyAuthenticationResponse(
        response.id(),
        response.rawId(),
        response.type(),
        response.clientDataJson(),
        response.authenticatorData(),
        response.signature(),
        handle,
        response.authenticatorAttachment());
  }

  @Test
  void ignoresACredentialIdThatIsNotShortBase64url() throws Exception {
    PasskeyService service = builder().build();
    register(service);
    for (String id : List.of("", "not base64!", "A".repeat(1367), "AB")) {
      PasskeyCeremony<PasskeyAuthenticationOptions> ceremony = service.startAuthentication(RP);
      PasskeyAuthenticationResponse good = authenticator.authenticate(ceremony.options());
      PasskeyAuthenticationResponse bad =
          new PasskeyAuthenticationResponse(
              id,
              good.rawId(),
              good.type(),
              good.clientDataJson(),
              good.authenticatorData(),
              good.signature(),
              good.userHandle(),
              null);
      assertEquals(
          new PasskeyVerification.Failed(PasskeyVerifyFailureReason.UNKNOWN_PASSKEY),
          service.finishAuthentication(RP, ceremony.ceremonyId(), bad));
      IdentityEvent.PasskeyVerifyFailed failed =
          assertInstanceOf(IdentityEvent.PasskeyVerifyFailed.class, last());
      assertNull(failed.credentialId());
    }
  }

  @Test
  void refusesAnAssertionWhoseBackupEligibilityChangedSinceRegistration() throws Exception {
    PasskeyService service = builder().build();
    register(service);
    authenticator.multiDevice = false;
    assertEquals(
        new PasskeyVerification.Failed(PasskeyVerifyFailureReason.INVALID),
        signIn(service, FinishPasskeyAuthentication.NONE));
  }

  @Test
  void acceptsAnIncreasingCounterAndRefusesOneThatGoesBackwards() throws Exception {
    authenticator.counting = true;
    PasskeyService service = builder().build();
    Passkey passkey = register(service);
    assertEquals(1, passkey.signCount());
    PasskeyVerification.Verified verified =
        assertInstanceOf(
            PasskeyVerification.Verified.class, signIn(service, FinishPasskeyAuthentication.NONE));
    assertEquals(2, verified.passkey().signCount());
    authenticator.credentials.get(0).signCount = 1;
    assertEquals(
        new PasskeyVerification.Failed(PasskeyVerifyFailureReason.SIGN_COUNT),
        signIn(service, FinishPasskeyAuthentication.NONE));
  }

  @Test
  void reportsAReplayWhenTheStoreRefusesTheUse() throws Exception {
    authenticator.counting = true;
    PasskeyService service = builder().build();
    register(service);
    PasskeyCeremony<PasskeyAuthenticationOptions> first = service.startAuthentication(RP);
    PasskeyCeremony<PasskeyAuthenticationOptions> second = service.startAuthentication(RP);
    PasskeyAuthenticationResponse a = authenticator.authenticate(first.options());
    PasskeyAuthenticationResponse b = authenticator.authenticate(second.options());
    // Record b's use first through the store so a's stored counter is stale.
    Passkey stored = store.findPasskey(a.id()).orElseThrow();
    store.recordUse(
        stored.credentialId(),
        new com.udibo.oauth2.identity.PasskeyUse(
            stored.signCount(), stored.signCount() + 5, true, clock.instant()));
    assertEquals(
        new PasskeyVerification.Failed(PasskeyVerifyFailureReason.SIGN_COUNT),
        service.finishAuthentication(RP, first.ceremonyId(), a));
    assertInstanceOf(
        PasskeyVerification.Failed.class, service.finishAuthentication(RP, second.ceremonyId(), b));
  }

  @Test
  void reportsReplayedWhenRecordUseLosesARace() throws Exception {
    authenticator.counting = true;
    MemoryPasskeyStore inner = new MemoryPasskeyStore();
    com.udibo.oauth2.identity.PasskeyStore racing =
        new com.udibo.oauth2.identity.PasskeyStore() {
          @Override
          public List<Passkey> listPasskeys(
              String userId, @org.jspecify.annotations.Nullable String rpId) {
            return inner.listPasskeys(userId, rpId);
          }

          @Override
          public java.util.Optional<Passkey> findPasskey(String credentialId) {
            return inner.findPasskey(credentialId);
          }

          @Override
          public com.udibo.oauth2.identity.PasskeyAddResult addPasskey(Passkey passkey, int limit) {
            return inner.addPasskey(passkey, limit);
          }

          @Override
          public boolean recordUse(String credentialId, com.udibo.oauth2.identity.PasskeyUse use) {
            return false;
          }

          @Override
          public boolean renamePasskey(String userId, String credentialId, String name) {
            return inner.renamePasskey(userId, credentialId, name);
          }

          @Override
          public boolean removePasskey(String userId, String credentialId) {
            return inner.removePasskey(userId, credentialId);
          }
        };
    PasskeyService service =
        PasskeyService.builder(racing, challenges).clock(clock).onEvent(events::add).build();
    register(service);
    assertEquals(
        new PasskeyVerification.Failed(PasskeyVerifyFailureReason.REPLAYED),
        signIn(service, FinishPasskeyAuthentication.NONE));
  }

  // Rate limits

  private static final class RecordingLimiter implements RateLimiter {
    final List<String> checked = new ArrayList<>();
    final List<String> reset = new ArrayList<>();
    boolean allow = true;
    boolean failReset = false;

    @Override
    public RateLimitResult check(String key) {
      checked.add(key);
      return new RateLimitResult(
          allow, allow ? 1 : 0, Instant.EPOCH, allow ? Duration.ZERO : Duration.ofSeconds(30));
    }

    @Override
    public void reset(String key) {
      reset.add(key);
      if (failReset) {
        throw new IllegalStateException("down");
      }
    }
  }

  @Test
  void throttlesFinishesWithoutALiveCeremonyByTheCallersKeyNotThePasskeys() throws Exception {
    RecordingLimiter limiter = new RecordingLimiter();
    PasskeyService service = builder().rateLimiter(limiter).build();
    register(service);
    PasskeyCeremony<PasskeyAuthenticationOptions> ceremony = service.startAuthentication(RP);
    PasskeyAuthenticationResponse response = authenticator.authenticate(ceremony.options());
    service.finishAuthentication(RP, "unknown", response);
    assertEquals(List.of(), limiter.checked);
    service.finishAuthentication(
        RP, "unknown", response, FinishPasskeyAuthentication.withRateLimitKey("tenant:1.2.3.4"));
    assertEquals(List.of("passkey:verify:anonymous:tenant:1.2.3.4"), limiter.checked);
    service.finishAuthentication(
        RP, "unknown", response, FinishPasskeyAuthentication.forUser(USER));
    assertEquals("passkey:verify:" + USER, limiter.checked.get(1));
  }

  @Test
  void throttlesABoundCeremonyPerUserAndResetsAfterSuccess() throws Exception {
    RecordingLimiter limiter = new RecordingLimiter();
    limiter.failReset = true;
    PasskeyService service = builder().rateLimiter(limiter).build();
    register(service);
    assertInstanceOf(
        PasskeyVerification.Verified.class,
        signIn(service, FinishPasskeyAuthentication.forUser(USER)));
    assertEquals(List.of("passkey:verify:" + USER), limiter.checked);
    assertEquals(List.of("passkey:verify:" + USER), limiter.reset);
  }

  @Test
  void throwsRateLimitedWhenEnforcing() throws Exception {
    RecordingLimiter limiter = new RecordingLimiter();
    PasskeyService service = builder().rateLimiter(limiter).build();
    Passkey passkey = register(service);
    limiter.allow = false;
    PasskeyCeremony<PasskeyAuthenticationOptions> ceremony = service.startAuthentication(RP, USER);
    PasskeyAuthenticationResponse response = authenticator.authenticate(ceremony.options());
    IdentityException error =
        assertThrows(
            IdentityException.class,
            () -> service.finishAuthentication(RP, ceremony.ceremonyId(), response));
    assertEquals(IdentityErrorCode.RATE_LIMITED, error.code());
    assertEquals(
        new IdentityEvent.PasskeyVerifyRateLimited(
            USER, passkey.credentialId(), Duration.ofSeconds(30), true),
        last());
  }

  @Test
  void letsAttemptsThroughInLogOnlyProtectionMode() throws Exception {
    PasskeyService service =
        builder()
            .rateLimiter(
                DefaultRateLimiter.builder(new MemoryRateLimitStore())
                    .limit(1)
                    .clock(clock)
                    .build())
            .protectionMode(ProtectionMode.LOG_ONLY)
            .build();
    register(service);
    authenticator.origin = "https://evil.test";
    signIn(service, FinishPasskeyAuthentication.forUser(USER));
    signIn(service, FinishPasskeyAuthentication.forUser(USER));
    authenticator.origin = "https://login.example.com";
    assertInstanceOf(
        PasskeyVerification.Verified.class,
        signIn(service, FinishPasskeyAuthentication.forUser(USER)));
    assertTrue(
        events.stream()
            .anyMatch(e ->
                e instanceof IdentityEvent.PasskeyVerifyRateLimited limited
                    && !limited.enforced()));
  }

  // Algorithms

  @Test
  void offersTheConfiguredAlgorithmsInPreferenceOrder() throws Exception {
    PasskeyService service =
        builder().algorithms(List.of(PasskeyAlgorithm.ES256, PasskeyAlgorithm.EDDSA)).build();
    PasskeyRegistrationOptions options =
        service.startRegistration(RP, PasskeyUser.of(USER, "a")).options();
    assertEquals(List.of(PasskeyAlgorithm.ES256, PasskeyAlgorithm.EDDSA), options.algorithms());
    Passkey passkey = register(service);
    assertEquals(PasskeyAlgorithm.ES256, authenticator.credentials.get(0).algorithm);
    assertInstanceOf(
        PasskeyVerification.Verified.class,
        signIn(service, FinishPasskeyAuthentication.forUser(passkey.userId())));
  }

  @Test
  void refusesANewPasskeyMadeWithAnAlgorithmItDidNotOffer() throws Exception {
    PasskeyService es256 = builder().algorithms(List.of(PasskeyAlgorithm.ES256)).build();
    PasskeyService eddsa = builder().algorithms(List.of(PasskeyAlgorithm.EDDSA)).build();
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        eddsa.startRegistration(RP, PasskeyUser.of(USER, "a"));
    PasskeyRegistrationOptions offered =
        es256.startRegistration(RP, PasskeyUser.of(USER, "a")).options();
    PasskeyRegistrationOptions forged =
        new PasskeyRegistrationOptions(
            ceremony.options().challenge(),
            offered.rpId(),
            offered.rpName(),
            offered.userHandle(),
            offered.userName(),
            offered.userDisplayName(),
            offered.algorithms(),
            offered.timeout(),
            offered.excludeCredentials(),
            offered.userVerification());
    assertEquals(
        new PasskeyRegistration.Failed(PasskeyRegistrationFailureReason.INVALID),
        eddsa.finishRegistration(RP, ceremony.ceremonyId(), USER, authenticator.register(forged)));
  }

  @Test
  void keepsSigningInPasskeysWhoseAlgorithmIsNoLongerOffered() throws Exception {
    register(builder().algorithms(List.of(PasskeyAlgorithm.RS256)).build());
    PasskeyService service = builder().algorithms(List.of(PasskeyAlgorithm.EDDSA)).build();
    assertInstanceOf(
        PasskeyVerification.Verified.class, signIn(service, FinishPasskeyAuthentication.NONE));
  }

  @Test
  void rejectsAnUnusableAlgorithmList() {
    PasskeyService.Builder builder = builder();
    assertThrows(IllegalArgumentException.class, () -> builder.algorithms(List.of()));
    assertThrows(
        IllegalArgumentException.class,
        () -> builder.algorithms(List.of(PasskeyAlgorithm.ES256, PasskeyAlgorithm.ES256)));
  }

  @Test
  void refusesToOfferMlDsaOnAJdkThatCannotVerifyIt() {
    assumeFalse(mlDsaAvailable());
    assertThrows(
        IllegalArgumentException.class,
        () -> builder().algorithms(List.of(PasskeyAlgorithm.ML_DSA_44)));
  }

  @Test
  void registersAndSignsInAnMlDsaPasskeyWhereTheJdkHasIt() throws Exception {
    org.junit.jupiter.api.Assumptions.assumeTrue(mlDsaAvailable());
    authenticator.supported = java.util.Set.of(PasskeyAlgorithm.ML_DSA_65);
    PasskeyService service =
        builder().algorithms(List.of(PasskeyAlgorithm.ML_DSA_65, PasskeyAlgorithm.ES256)).build();
    register(service);
    assertInstanceOf(
        PasskeyVerification.Verified.class, signIn(service, FinishPasskeyAuthentication.NONE));
  }

  private static boolean mlDsaAvailable() {
    try {
      Signature.getInstance("ML-DSA");
      return true;
    } catch (java.security.NoSuchAlgorithmException e) {
      return false;
    }
  }

  // Management

  @Test
  void renamesWithATrimmedBoundedNameAndRemovesOnlyTheOwnersPasskey() throws Exception {
    PasskeyService service = builder().build();
    Passkey passkey = register(service);
    assertEquals("My key", passkey.name());
    assertTrue(service.renamePasskey(USER, passkey.credentialId(), "  Laptop ﻿"));
    assertEquals(new IdentityEvent.PasskeyRenamed(USER, passkey.credentialId()), last());
    assertEquals("Laptop", store.findPasskey(passkey.credentialId()).orElseThrow().name());
    assertTrue(service.renamePasskey(USER, passkey.credentialId(), "   "));
    assertEquals("Passkey", store.findPasskey(passkey.credentialId()).orElseThrow().name());
    int count = events.size();
    assertFalse(service.renamePasskey(OTHER, passkey.credentialId(), "Mine"));
    assertFalse(service.removePasskey(OTHER, passkey.credentialId()));
    assertEquals(count, events.size());
    assertTrue(service.removePasskey(USER, passkey.credentialId()));
    assertEquals(new IdentityEvent.PasskeyRemoved(USER, passkey.credentialId()), last());
    assertTrue(service.listPasskeys(USER, RP.id()).isEmpty());
  }

  @Test
  void rejectsUnusableConfiguration() {
    PasskeyService.Builder builder = builder();
    assertThrows(IllegalArgumentException.class, () -> builder.maxPasskeysPerUser(0));
    assertThrows(IllegalArgumentException.class, () -> builder.challengeTtl(Duration.ZERO));
    assertThrows(
        IllegalArgumentException.class,
        () -> PasskeyRelyingParty.of("login.example.com", "Example", List.of()));
    assertThrows(
        IllegalArgumentException.class,
        () -> PasskeyRelyingParty.of("", "Example", List.of("https://login.example.com")));
    for (String bad :
        List.of(
            "https://app.example.net/",
            "https://app.example.net/path",
            "ftp://app.example.net",
            "https://APP.example.net",
            "https://app.example.net:443",
            "not an origin")) {
      assertThrows(IllegalArgumentException.class, () -> RP.withTopOrigins(List.of(bad)), bad);
    }
    assertEquals(
        List.of("https://app.example.net", "http://localhost:8080"),
        RP.withTopOrigins(List.of("https://app.example.net", "http://localhost:8080"))
            .topOrigins());
    for (String bad :
        List.of("https://login.example.com/", "http://shop.example", "not an origin")) {
      assertThrows(IllegalArgumentException.class, () -> RP.withRelatedOrigins(List.of(bad)), bad);
    }
    assertThrows(
        IllegalArgumentException.class,
        () ->
            PasskeyRelyingParty.of(
                "login.example.com", "Example", List.of("https://login.shop.example")));
    assertEquals(
        List.of("https://login.shop.example", "http://tenant.app.localhost:3000"),
        RP.withRelatedOrigins(
                List.of("https://login.shop.example", "http://tenant.app.localhost:3000"))
            .relatedOrigins());
    assertThrows(IllegalArgumentException.class, () -> PasskeyUser.of("", "a"));
    assertThrows(IllegalArgumentException.class, () -> PasskeyUser.of("é".repeat(33), "a"));
    PasskeyUser.of("x".repeat(64), "a");
  }

  @Test
  void acceptsACrossOriginCeremonyOnlyUnderAnAllowedTopOrigin() throws Exception {
    PasskeyRelyingParty embedded = RP.withTopOrigins(List.of("https://app.example.net"));
    PasskeyService service = builder().build();
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        service.startRegistration(embedded, PasskeyUser.of(USER, "a"));
    authenticator.clientDataExtra = ",\"crossOrigin\":true";
    assertEquals(
        new PasskeyRegistration.Failed(PasskeyRegistrationFailureReason.INVALID),
        service.finishRegistration(
            embedded, ceremony.ceremonyId(), USER, authenticator.register(ceremony.options())));
    ceremony = service.startRegistration(embedded, PasskeyUser.of(USER, "a"));
    authenticator.clientDataExtra =
        ",\"crossOrigin\":true,\"topOrigin\":\"https://app.example.net\"";
    assertInstanceOf(
        PasskeyRegistration.Registered.class,
        service.finishRegistration(
            embedded, ceremony.ceremonyId(), USER, authenticator.register(ceremony.options())));
  }

  @Test
  void acceptsACeremonyFromARelatedOriginOnlyWhenListed() throws Exception {
    PasskeyService service = builder().build();
    authenticator.origin = "https://login.shop.example";
    PasskeyCeremony<PasskeyRegistrationOptions> ceremony =
        service.startRegistration(RP, PasskeyUser.of(USER, "a"));
    assertEquals(
        new PasskeyRegistration.Failed(PasskeyRegistrationFailureReason.INVALID),
        service.finishRegistration(
            RP, ceremony.ceremonyId(), USER, authenticator.register(ceremony.options())));
    PasskeyRelyingParty related = RP.withRelatedOrigins(List.of("https://login.shop.example"));
    ceremony = service.startRegistration(related, PasskeyUser.of(USER, "a"));
    assertInstanceOf(
        PasskeyRegistration.Registered.class,
        service.finishRegistration(
            related, ceremony.ceremonyId(), USER, authenticator.register(ceremony.options())));
  }

  // JSON forms

  @Test
  void readsTheBrowsersJsonLeniently() {
    PasskeyRegistrationResponse registration =
        PasskeyRegistrationResponse.fromJson(
            "{\"id\":\"abc\",\"rawId\":\"abc\",\"type\":\"public-key\",\"response\":"
                + "{\"clientDataJSON\":\"cd\",\"attestationObject\":\"ao\","
                + "\"transports\":[\"usb\",5]},\"authenticatorAttachment\":\"cross-platform\","
                + "\"clientExtensionResults\":{}}");
    assertEquals(
        new PasskeyRegistrationResponse(
            "abc", "abc", "public-key", "cd", "ao", List.of("usb"), "cross-platform"),
        registration);
    assertEquals(
        new PasskeyRegistrationResponse("", "", "", "", "", List.of(), null),
        PasskeyRegistrationResponse.fromJson("{\"id\":5,\"response\":[]}"));
    assertThrows(IllegalArgumentException.class, () -> PasskeyRegistrationResponse.fromJson("[]"));
    assertThrows(IllegalArgumentException.class, () -> PasskeyAuthenticationResponse.fromJson("{"));

    PasskeyAuthenticationResponse absent =
        PasskeyAuthenticationResponse.fromJson(
            "{\"id\":\"abc\",\"rawId\":\"abc\",\"type\":\"public-key\",\"response\":"
                + "{\"clientDataJSON\":\"cd\",\"authenticatorData\":\"ad\",\"signature\":\"s\"}}");
    assertEquals(PasskeyAuthenticationResponse.UserHandle.ABSENT, absent.userHandle());
    assertEquals("ad", absent.authenticatorData());
    assertEquals("s", absent.signature());
    assertEquals(
        PasskeyAuthenticationResponse.UserHandle.NULL,
        PasskeyAuthenticationResponse.fromJson("{\"response\":{\"userHandle\":null}}")
            .userHandle());
    assertEquals(
        PasskeyAuthenticationResponse.UserHandle.NULL,
        PasskeyAuthenticationResponse.fromJson("{\"response\":{\"userHandle\":7}}").userHandle());
    assertEquals(
        new PasskeyAuthenticationResponse.UserHandle.Present("dXNlcg"),
        PasskeyAuthenticationResponse.fromJson("{\"response\":{\"userHandle\":\"dXNlcg\"}}")
            .userHandle());
  }
}
