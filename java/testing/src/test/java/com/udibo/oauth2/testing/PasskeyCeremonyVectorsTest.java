package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.identity.FinishPasskeyAuthentication;
import com.udibo.oauth2.identity.Passkey;
import com.udibo.oauth2.identity.PasskeyAuthenticationResponse;
import com.udibo.oauth2.identity.PasskeyCeremonyKind;
import com.udibo.oauth2.identity.PasskeyChallenge;
import com.udibo.oauth2.identity.PasskeyRegistration;
import com.udibo.oauth2.identity.PasskeyRegistrationResponse;
import com.udibo.oauth2.identity.PasskeyRelyingParty;
import com.udibo.oauth2.identity.PasskeyService;
import com.udibo.oauth2.identity.PasskeyUserVerification;
import com.udibo.oauth2.identity.PasskeyVerification;
import com.udibo.oauth2.internal.Json;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Replays {@code conformance/vectors/passkey-ceremonies.json} through {@link PasskeyService} with
 * the memory stores, as its description says, and compares the fields each case lists.
 */
class PasskeyCeremonyVectorsTest {
  private static final String CEREMONY = "vector-ceremony";
  private static final Instant FAR_FUTURE = Instant.ofEpochSecond(4_102_444_800L);

  @SuppressWarnings("unchecked")
  private static Map<String, Object> vector(String file) throws Exception {
    Path path =
        Path.of(System.getProperty("udibo.repository.dir", "../.."))
            .resolve("conformance/vectors/" + file);
    return (Map<String, Object>) Json.parse(Files.readAllBytes(path));
  }

  @Test
  @SuppressWarnings("unchecked")
  void everyCeremonyAnswersWhatTheVectorExpects() throws Exception {
    List<String> problems = new ArrayList<>();
    List<Map<String, Object>> cases =
        (List<Map<String, Object>>) vector("passkey-ceremonies.json").get("cases");
    assertTrue(cases.size() > 30, "the vector file has its cases");
    for (Map<String, Object> c : cases) {
      Map<String, Object> answer = replay(c);
      Map<String, Object> expected = (Map<String, Object>) c.get("expected");
      for (Map.Entry<String, Object> field : expected.entrySet()) {
        Object got = answer.get(field.getKey());
        Object want = field.getValue();
        if (want instanceof Number n && got instanceof Number g) {
          want = n.longValue();
          got = g.longValue();
        }
        if (!java.util.Objects.equals(want, got)) {
          problems.add(c.get("name") + ": " + field.getKey() + " is " + got + ", want " + want);
        }
      }
    }
    assertEquals(List.of(), problems);
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> replay(Map<String, Object> c) throws Exception {
    MemoryPasskeyStore store = new MemoryPasskeyStore();
    MemoryPasskeyChallengeStore challenges = new MemoryPasskeyChallengeStore();
    PasskeyService service =
        PasskeyService.builder(store, challenges)
            .userVerification(
                "required".equals(c.get("user_verification"))
                    ? PasskeyUserVerification.REQUIRED
                    : PasskeyUserVerification.PREFERRED)
            .build();
    Map<String, Object> rp = (Map<String, Object>) c.get("relying_party");
    String rpId = (String) rp.get("id");
    PasskeyRelyingParty relyingParty;
    try {
      relyingParty = PasskeyRelyingParty.of(rpId, "Vectors", (List<String>) rp.get("origins"));
    } catch (IllegalArgumentException e) {
      return Map.of("configuration_refused", true);
    }
    Map<String, Object> challenge = (Map<String, Object>) c.get("challenge");
    challenges.put(
        CEREMONY,
        new PasskeyChallenge(
            (String) challenge.get("challenge"),
            "registration".equals(challenge.get("ceremony"))
                ? PasskeyCeremonyKind.REGISTRATION
                : PasskeyCeremonyKind.AUTHENTICATION,
            rpId,
            (String) challenge.get("user_id"),
            FAR_FUTURE));
    String response = Json.write(c.get("response"));
    Map<String, Object> out = new LinkedHashMap<>();
    if ("registration".equals(c.get("ceremony"))) {
      PasskeyRegistration result =
          service.finishRegistration(
              relyingParty,
              CEREMONY,
              (String) c.get("user_id"),
              PasskeyRegistrationResponse.fromJson(response));
      switch (result) {
        case PasskeyRegistration.Registered registered -> {
          Passkey passkey = registered.passkey();
          out.put("registered", true);
          out.put("credential_id", passkey.credentialId());
          out.put(
              "public_key",
              Base64.getUrlEncoder().withoutPadding().encodeToString(passkey.publicKey()));
          out.put("sign_count", passkey.signCount());
          out.put("multi_device", passkey.multiDevice());
          out.put("backed_up", passkey.backedUp());
          out.put("user_verified", registered.userVerified());
          out.put("transports", passkey.transports());
        }
        case PasskeyRegistration.Failed failed -> {
          out.put("registered", false);
          out.put("reason", failed.reason().value());
        }
      }
      return out;
    }
    Map<String, Object> stored = (Map<String, Object>) c.get("stored");
    store.addPasskey(
        Passkey.builder(
                (String) stored.get("credential_id"),
                (String) stored.get("user_id"),
                (String) stored.get("rp_id"),
                Base64.getUrlDecoder()
                    .decode(
                        ((String) stored.get("public_key")).getBytes(StandardCharsets.US_ASCII)),
                Instant.EPOCH)
            .signCount(((Number) stored.get("sign_count")).longValue())
            .multiDevice(Boolean.TRUE.equals(stored.get("multi_device")))
            .backedUp(false)
            .aaguid("00000000-0000-0000-0000-000000000000")
            .name("Passkey")
            .build(),
        25);
    PasskeyVerification result =
        service.finishAuthentication(
            relyingParty,
            CEREMONY,
            PasskeyAuthenticationResponse.fromJson(response),
            FinishPasskeyAuthentication.NONE);
    switch (result) {
      case PasskeyVerification.Verified verified -> {
        out.put("valid", true);
        out.put("user_id", verified.userId());
        out.put("sign_count", verified.passkey().signCount());
        out.put("user_verified", verified.userVerified());
        out.put("backed_up", verified.passkey().backedUp());
      }
      case PasskeyVerification.Failed failed -> {
        out.put("valid", false);
        out.put("reason", failed.reason().value());
      }
    }
    return out;
  }
}
