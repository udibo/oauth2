package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.udibo.oauth2.identity.Passkey;
import com.udibo.oauth2.identity.PasskeyAlgorithm;
import com.udibo.oauth2.identity.PasskeyRegistrationOptions;
import com.udibo.oauth2.identity.PasskeyRelyingParty;
import com.udibo.oauth2.identity.PasskeyService;
import com.udibo.oauth2.identity.PasskeyUser;
import com.udibo.oauth2.internal.Json;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.snakeyaml.engine.v2.api.Load;
import org.snakeyaml.engine.v2.api.LoadSettings;

/** Checks the passkey service against {@code spec/passkeys.yaml}. */
class PasskeySpecTest {
  @SuppressWarnings("unchecked")
  private static Map<String, Object> spec() throws Exception {
    Path path =
        Path.of(System.getProperty("udibo.repository.dir", "../..")).resolve("spec/passkeys.yaml");
    return (Map<String, Object>)
        new Load(LoadSettings.builder().build()).loadFromString(Files.readString(path));
  }

  @Test
  @SuppressWarnings("unchecked")
  void matchesTheSharedDefaults() throws Exception {
    Map<String, Object> spec = spec();
    Map<String, Object> algorithms = (Map<String, Object>) spec.get("algorithms");
    assertEquals(
        algorithms.get("default"),
        PasskeyAlgorithm.DEFAULTS.stream().map(PasskeyAlgorithm::value).toList());
    assertEquals(
        algorithms.get("opt_in"),
        List.of(PasskeyAlgorithm.ML_DSA_44, PasskeyAlgorithm.ML_DSA_65, PasskeyAlgorithm.ML_DSA_87)
            .stream()
            .map(PasskeyAlgorithm::value)
            .toList());
    Map<String, Object> defaults = new HashMap<>();
    for (Map<String, Object> entry : (List<Map<String, Object>>) spec.get("defaults")) {
      defaults.put((String) entry.get("name"), entry.get("value"));
    }
    assertEquals(
        Duration.ofSeconds(((Number) defaults.get("challenge_ttl")).longValue()),
        PasskeyService.DEFAULT_CHALLENGE_TTL);
    assertEquals(
        ((Number) defaults.get("max_passkeys_per_user")).intValue(),
        PasskeyService.DEFAULT_MAX_PASSKEYS_PER_USER);
    assertEquals(
        ((Number) defaults.get("max_user_handle_bytes")).intValue(),
        PasskeyUser.MAX_USER_HANDLE_BYTES);

    PasskeyService service =
        PasskeyService.builder(new MemoryPasskeyStore(), new MemoryPasskeyChallengeStore()).build();
    assertEquals(PasskeyService.DEFAULT_MAX_PASSKEYS_PER_USER, service.maxPasskeysPerUser());
    PasskeyRelyingParty rp =
        PasskeyRelyingParty.of(
            "login.example.com", "Example", List.of("https://login.example.com"));
    PasskeyRegistrationOptions registration =
        service.startRegistration(rp, PasskeyUser.of("u", "u")).options();
    Map<?, ?> json = (Map<?, ?>) Json.parse(registration.toJson());
    Map<?, ?> selection = (Map<?, ?>) json.get("authenticatorSelection");
    assertEquals(defaults.get("resident_key"), selection.get("residentKey"));
    assertEquals(defaults.get("registration_user_verification"), selection.get("userVerification"));
    assertEquals(defaults.get("attestation"), json.get("attestation"));
    Map<?, ?> authentication =
        (Map<?, ?>) Json.parse(service.startAuthentication(rp).options().toJson());
    assertEquals(
        defaults.get("authentication_user_verification"), authentication.get("userVerification"));

    long maxName = ((Number) defaults.get("max_name_length")).longValue();
    String name = "n".repeat((int) maxName + 1);
    Passkey stored = registerNamed(service, rp, name);
    assertEquals(maxName, stored.name().codePointCount(0, stored.name().length()));
    assertEquals("Passkey", registerNamed(service, rp, " ").name());
  }

  private static Passkey registerNamed(PasskeyService service, PasskeyRelyingParty rp, String name)
      throws Exception {
    var ceremony = service.startRegistration(rp, PasskeyUser.of("u", "u"));
    var response = new TestAuthenticator().register(ceremony.options());
    var result = service.finishRegistration(rp, ceremony.ceremonyId(), "u", response, name);
    return ((com.udibo.oauth2.identity.PasskeyRegistration.Registered) result).passkey();
  }
}
