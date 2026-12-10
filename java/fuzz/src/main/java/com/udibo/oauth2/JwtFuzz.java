package com.udibo.oauth2;

import com.udibo.oauth2.internal.Json;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/** Fuzzes compact JWS verification against a fixed ES256 key, with and without the expiry check. */
public final class JwtFuzz {
  // The jws.json key es256-a's public half, as rust/fuzz uses.
  private static final Map<String, @Nullable Object> JWK =
      Json.parseObject(
          ("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"Uqak1t9cA0m8LgyPOQYuUrVr15iUCi9zSDtMdh0bYZw\","
                  + "\"y\":\"4vsz0fV_k5gJ1CKawxwJDAmtlkLlCuE3bHQ5PPjKspg\",\"alg\":\"ES256\","
                  + "\"kid\":\"es256-a\"}")
              .getBytes(StandardCharsets.UTF_8));

  private JwtFuzz() {}

  /**
   * One input.
   *
   * @param input the compact JWS, as UTF-8
   */
  public static void fuzzerTestOneInput(byte[] input) {
    String jwt = new String(input, StandardCharsets.UTF_8);
    SigningKey.verifyJwt(jwt, JWK, Clock.systemUTC(), true);
    SigningKey.verifyJwt(jwt, JWK);
  }
}
