package com.udibo.oauth2.identity;

import com.udibo.oauth2.internal.Json;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * The options a browser passes to {@code navigator.credentials.get()}. Send {@link #toJson()}; the
 * browser's {@code PublicKeyCredential.parseRequestOptionsFromJSON} reads it.
 *
 * @param rpId the RP ID
 * @param challenge the base64url challenge
 * @param allowCredentials the identified user's passkeys, or {@code null} for passkey sign-in,
 *     where the browser offers every passkey it holds for the relying party
 * @param timeout how long the ceremony stays open
 * @param userVerification whether user verification is preferred or required
 */
public record PasskeyAuthenticationOptions(
    String rpId,
    String challenge,
    @Nullable List<PasskeyCredentialDescriptor> allowCredentials,
    Duration timeout,
    PasskeyUserVerification userVerification) {
  /**
   * Checks the fields.
   *
   * @param rpId the RP ID
   * @param challenge the base64url challenge
   * @param allowCredentials the allowed credentials, or {@code null}
   * @param timeout the ceremony timeout
   * @param userVerification the user-verification requirement
   */
  public PasskeyAuthenticationOptions {
    Objects.requireNonNull(rpId, "rpId");
    Objects.requireNonNull(challenge, "challenge");
    allowCredentials = allowCredentials == null ? null : List.copyOf(allowCredentials);
    Objects.requireNonNull(timeout, "timeout");
    Objects.requireNonNull(userVerification, "userVerification");
  }

  /**
   * The allowed credentials, when a user was identified.
   *
   * @return the descriptors, or empty for passkey sign-in
   */
  public Optional<List<PasskeyCredentialDescriptor>> allowed() {
    return Optional.ofNullable(allowCredentials);
  }

  /**
   * The W3C JSON form, with the member names the specification gives them. {@code allowCredentials}
   * is absent for passkey sign-in.
   *
   * @return the JSON text
   */
  public String toJson() {
    Map<String, Object> json = new LinkedHashMap<>();
    json.put("rpId", rpId);
    json.put("challenge", challenge);
    List<PasskeyCredentialDescriptor> allow = allowCredentials;
    if (allow != null) {
      List<Object> list = new ArrayList<>();
      for (PasskeyCredentialDescriptor descriptor : allow) {
        list.add(descriptor.json());
      }
      json.put("allowCredentials", list);
    }
    json.put("timeout", timeout.toMillis());
    json.put("userVerification", userVerification.value());
    return Json.write(json);
  }
}
