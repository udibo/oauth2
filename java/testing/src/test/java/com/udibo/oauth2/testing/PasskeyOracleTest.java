package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.identity.PasskeyAlgorithm;
import com.udibo.oauth2.identity.PasskeyAuthenticationOptions;
import com.udibo.oauth2.identity.PasskeyAuthenticationResponse;
import com.udibo.oauth2.identity.PasskeyCeremony;
import com.udibo.oauth2.identity.PasskeyRegistration;
import com.udibo.oauth2.identity.PasskeyRegistrationOptions;
import com.udibo.oauth2.identity.PasskeyRegistrationResponse;
import com.udibo.oauth2.identity.PasskeyRelyingParty;
import com.udibo.oauth2.identity.PasskeyService;
import com.udibo.oauth2.identity.PasskeyUser;
import com.udibo.oauth2.identity.PasskeyVerification;
import com.udibo.oauth2.identity.PasskeyVerifyFailureReason;
import com.webauthn4j.WebAuthnManager;
import com.webauthn4j.credential.CredentialRecordImpl;
import com.webauthn4j.data.AuthenticationParameters;
import com.webauthn4j.data.AuthenticationRequest;
import com.webauthn4j.data.PublicKeyCredentialParameters;
import com.webauthn4j.data.PublicKeyCredentialType;
import com.webauthn4j.data.RegistrationData;
import com.webauthn4j.data.RegistrationParameters;
import com.webauthn4j.data.RegistrationRequest;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.data.client.Origin;
import com.webauthn4j.data.client.challenge.DefaultChallenge;
import com.webauthn4j.server.ServerProperty;
import com.webauthn4j.verifier.exception.VerificationException;
import java.util.List;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * Checks the software authenticator and the passkey service against webauthn4j, an independent
 * WebAuthn verifier: every response both accept here is one webauthn4j accepts too, and a forged
 * signature is refused by both.
 */
class PasskeyOracleTest {
  private static final PasskeyRelyingParty RP =
      PasskeyRelyingParty.of("login.example.com", "Example", List.of("https://login.example.com"));
  private static final WebAuthnManager ORACLE = WebAuthnManager.createNonStrictWebAuthnManager();

  private static ServerProperty server(String challenge) {
    return ServerProperty.builder()
        .origin(Origin.create(RP.origins().get(0)))
        .rpId(RP.id())
        .challenge(new DefaultChallenge(Crypto.base64urlDecode(challenge)))
        .build();
  }

  private static COSEAlgorithmIdentifier cose(PasskeyAlgorithm algorithm) {
    return switch (algorithm) {
      case ES256 -> COSEAlgorithmIdentifier.ES256;
      case RS256 -> COSEAlgorithmIdentifier.RS256;
      case EDDSA -> COSEAlgorithmIdentifier.EdDSA;
      default -> throw new IllegalArgumentException(algorithm.value());
    };
  }

  @ParameterizedTest
  @EnumSource(
      value = PasskeyAlgorithm.class,
      names = {"ES256", "EDDSA", "RS256"})
  void webauthn4jAgreesWithTheService(PasskeyAlgorithm algorithm) throws Exception {
    PasskeyService service =
        PasskeyService.builder(new MemoryPasskeyStore(), new MemoryPasskeyChallengeStore())
            .algorithms(List.of(algorithm))
            .build();
    TestAuthenticator authenticator = new TestAuthenticator();
    authenticator.counting = true;

    PasskeyCeremony<PasskeyRegistrationOptions> registration =
        service.startRegistration(RP, PasskeyUser.of("user-1", "a@example.com"));
    PasskeyRegistrationResponse created = authenticator.register(registration.options());
    RegistrationData data =
        ORACLE.verify(
            new RegistrationRequest(
                Crypto.base64urlDecode(created.attestationObject()),
                Crypto.base64urlDecode(created.clientDataJson())),
            new RegistrationParameters(
                server(registration.options().challenge()),
                List.of(
                    new PublicKeyCredentialParameters(
                        PublicKeyCredentialType.PUBLIC_KEY, cose(algorithm))),
                false,
                true));
    assertInstanceOf(
        PasskeyRegistration.Registered.class,
        service.finishRegistration(RP, registration.ceremonyId(), "user-1", created));

    CredentialRecordImpl record =
        new CredentialRecordImpl(
            data.getAttestationObject(),
            data.getCollectedClientData(),
            data.getClientExtensions(),
            data.getTransports());
    PasskeyCeremony<PasskeyAuthenticationOptions> signIn = service.startAuthentication(RP);
    PasskeyAuthenticationResponse asserted = authenticator.authenticate(signIn.options());
    ORACLE.verify(request(asserted, asserted.signature()), parameters(signIn, record));
    assertInstanceOf(
        PasskeyVerification.Verified.class,
        service.finishAuthentication(RP, signIn.ceremonyId(), asserted));

    PasskeyCeremony<PasskeyAuthenticationOptions> forged = service.startAuthentication(RP);
    PasskeyAuthenticationResponse next = authenticator.authenticate(forged.options());
    byte[] signature = Crypto.base64urlDecode(next.signature());
    signature[signature.length - 1] ^= 1;
    String bad = Crypto.base64urlEncode(signature);
    assertThrows(
        VerificationException.class,
        () -> ORACLE.verify(request(next, bad), parameters(forged, record)));
    PasskeyAuthenticationResponse tampered =
        new PasskeyAuthenticationResponse(
            next.id(),
            next.rawId(),
            next.type(),
            next.clientDataJson(),
            next.authenticatorData(),
            bad,
            next.userHandle(),
            null);
    assertEquals(
        new PasskeyVerification.Failed(PasskeyVerifyFailureReason.INVALID),
        service.finishAuthentication(RP, forged.ceremonyId(), tampered));
  }

  private static AuthenticationRequest request(
      PasskeyAuthenticationResponse response, String signature) {
    PasskeyAuthenticationResponse.UserHandle handle = response.userHandle();
    byte[] userHandle =
        handle instanceof PasskeyAuthenticationResponse.UserHandle.Present present
            ? Crypto.base64urlDecode(present.value())
            : null;
    return new AuthenticationRequest(
        Crypto.base64urlDecode(response.id()),
        userHandle,
        Crypto.base64urlDecode(response.authenticatorData()),
        Crypto.base64urlDecode(response.clientDataJson()),
        null,
        Crypto.base64urlDecode(signature));
  }

  private static AuthenticationParameters parameters(
      PasskeyCeremony<PasskeyAuthenticationOptions> ceremony, CredentialRecordImpl record) {
    return new AuthenticationParameters(
        server(ceremony.options().challenge()), record, null, false, true);
  }
}
