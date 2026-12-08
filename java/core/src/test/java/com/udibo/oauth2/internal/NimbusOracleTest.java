package com.udibo.oauth2.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Nimbus JOSE + JWT as a test-only oracle: both libraries must accept each other's output. */
class NimbusOracleTest {
  @ParameterizedTest
  @ValueSource(strings = {"ES256", "RS256"})
  void signaturesAndThumbprintsAgreeWithNimbus(String alg) throws Exception {
    Map<String, Object> jwk = Keys.generate(alg);
    JWK nimbus = JWK.parse(Json.write(jwk));
    assertEquals(nimbus.computeThumbprint().toString(), Jwk.thumbprint(jwk));

    Map<String, Object> header = new LinkedHashMap<>();
    header.put("alg", alg);
    String ours = Jws.sign(header, Map.of("sub", "user-1"), Jwk.importPrivate(jwk));
    JWSVerifier verifier =
        alg.equals("ES256")
            ? new ECDSAVerifier((ECKey) nimbus.toPublicJWK())
            : new RSASSAVerifier((RSAKey) nimbus.toPublicJWK());
    assertTrue(JWSObject.parse(ours).verify(verifier));

    JWSSigner signer =
        alg.equals("ES256") ? new ECDSASigner((ECKey) nimbus) : new RSASSASigner((RSAKey) nimbus);
    JWSObject theirs =
        new JWSObject(new JWSHeader(JWSAlgorithm.parse(alg)), new Payload("{\"sub\":\"user-2\"}"));
    theirs.sign(signer);
    Jws.Verified verified =
        Jws.verify(
                theirs.serialize(),
                Jwk.importPublic(Keys.publicJwk(jwk)),
                Instant.ofEpochSecond(1000),
                Duration.ZERO)
            .orElseThrow();
    assertEquals("user-2", verified.payload().get("sub"));
  }
}
