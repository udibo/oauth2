package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.JwksTokenReader;
import com.udibo.oauth2.User;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpResponse;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

/** The token-reader contract against the JWKS access token reader. */
class JwksTokenReaderContractTest
    implements TokenReaderContract<
        JwksTokenReaderContractTest.App, JwksTokenReaderContractTest.Member> {
  record App(String id) implements Client {}

  record Member(String id) implements User {}

  private static final String ISSUER = "https://issuer.contract.test";
  private static final String AUDIENCE = "https://api.contract.test";
  private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

  private static String b64(String json) {
    return B64.encodeToString(json.getBytes(StandardCharsets.UTF_8));
  }

  private static String coordinate(BigInteger value) {
    byte[] bytes = value.toByteArray();
    byte[] fixed = new byte[32];
    int copy = Math.min(32, bytes.length);
    System.arraycopy(bytes, bytes.length - copy, fixed, 32 - copy, copy);
    return B64.encodeToString(fixed);
  }

  private static String sign(KeyPair pair, String claims) throws Exception {
    String input = b64("{\"alg\":\"ES256\",\"typ\":\"at+jwt\",\"kid\":\"k1\"}") + "." + b64(claims);
    Signature signature = Signature.getInstance("SHA256withECDSAinP1363Format");
    signature.initSign(pair.getPrivate());
    signature.update(input.getBytes(StandardCharsets.US_ASCII));
    return input + "." + B64.encodeToString(signature.sign());
  }

  @Override
  public Fixture<App, Member> newFixture() throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair pair = generator.generateKeyPair();
    ECPublicKey key = (ECPublicKey) pair.getPublic();
    String jwks =
        "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"k1\",\"x\":\""
            + coordinate(key.getW().getAffineX())
            + "\",\"y\":\""
            + coordinate(key.getW().getAffineY())
            + "\"}]}";
    long now = Instant.now().getEpochSecond();
    String claims =
        "{\"iss\":\"%s\",\"aud\":\"%s\",\"sub\":\"user-1\",\"client_id\":\"client-1\",\"iat\":%d,"
            + "\"exp\":%d,\"jti\":\"t1\",\"scope\":\"read write\"%s}";
    String valid = sign(pair, claims.formatted(ISSUER, AUDIENCE, now - 5, now + 600, ""));
    String expired = sign(pair, claims.formatted(ISSUER, AUDIENCE, now - 900, now - 600, ""));
    String audience =
        sign(pair, claims.formatted(ISSUER, "https://other.test", now, now + 600, ""));
    char[] tampered = valid.toCharArray();
    tampered[valid.lastIndexOf('.') + 2] = tampered[valid.lastIndexOf('.') + 2] == 'A' ? 'B' : 'A';
    JwksTokenReader<App, Member> reader =
        JwksTokenReader.<App, Member>builder(ISSUER, AUDIENCE)
            .jwksUri(ISSUER + "/jwks")
            .transport((request, limits) ->
                HttpResponse.of(200, HttpHeaders.of("Content-Type", "application/json"), jwks))
            .client(c -> new App((String) c.get("client_id")))
            .user(c -> new Member((String) c.get("sub")))
            .build();
    return new Fixture<>(
        reader,
        valid,
        "client-1",
        "user-1",
        "read write",
        List.of(
            "unknown-token", expired, audience, new String(tampered), Arrays.toString(new int[0])));
  }
}
