package com.udibo.oauth2.identity;

import com.udibo.oauth2.internal.Json;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The options a browser passes to {@code navigator.credentials.create()}. Send {@link #toJson()};
 * the browser's {@code PublicKeyCredential.parseCreationOptionsFromJSON} reads it. Every passkey is
 * discoverable and attestation is never requested.
 *
 * @param challenge the base64url challenge
 * @param rpId the RP ID
 * @param rpName the name a browser may show
 * @param userHandle the user handle (the user id's UTF-8 bytes), base64url
 * @param userName the account name
 * @param userDisplayName the friendlier name
 * @param algorithms the algorithms offered, most preferred first
 * @param timeout how long the ceremony stays open
 * @param excludeCredentials the user's existing passkeys under this relying party
 * @param userVerification whether user verification is preferred or required
 */
public record PasskeyRegistrationOptions(
    String challenge,
    String rpId,
    String rpName,
    String userHandle,
    String userName,
    String userDisplayName,
    List<PasskeyAlgorithm> algorithms,
    Duration timeout,
    List<PasskeyCredentialDescriptor> excludeCredentials,
    PasskeyUserVerification userVerification) {
  /**
   * Checks the fields.
   *
   * @param challenge the base64url challenge
   * @param rpId the RP ID
   * @param rpName the display name
   * @param userHandle the user handle, base64url
   * @param userName the account name
   * @param userDisplayName the friendlier name
   * @param algorithms the algorithms offered
   * @param timeout the ceremony timeout
   * @param excludeCredentials the credentials to exclude
   * @param userVerification the user-verification requirement
   */
  public PasskeyRegistrationOptions {
    Objects.requireNonNull(challenge, "challenge");
    Objects.requireNonNull(rpId, "rpId");
    Objects.requireNonNull(rpName, "rpName");
    Objects.requireNonNull(userHandle, "userHandle");
    Objects.requireNonNull(userName, "userName");
    Objects.requireNonNull(userDisplayName, "userDisplayName");
    algorithms = List.copyOf(algorithms);
    Objects.requireNonNull(timeout, "timeout");
    excludeCredentials = List.copyOf(excludeCredentials);
    Objects.requireNonNull(userVerification, "userVerification");
  }

  /**
   * The W3C JSON form, with the member names the specification gives them.
   *
   * @return the JSON text
   */
  public String toJson() {
    Map<String, Object> json = new LinkedHashMap<>();
    json.put("challenge", challenge);
    Map<String, Object> rp = new LinkedHashMap<>();
    rp.put("name", rpName);
    rp.put("id", rpId);
    json.put("rp", rp);
    Map<String, Object> user = new LinkedHashMap<>();
    user.put("id", userHandle);
    user.put("name", userName);
    user.put("displayName", userDisplayName);
    json.put("user", user);
    List<Object> params = new ArrayList<>();
    for (PasskeyAlgorithm algorithm : algorithms) {
      Map<String, Object> param = new LinkedHashMap<>();
      param.put("alg", algorithm.coseId());
      param.put("type", "public-key");
      params.add(param);
    }
    json.put("pubKeyCredParams", params);
    json.put("timeout", timeout.toMillis());
    json.put("attestation", "none");
    List<Object> exclude = new ArrayList<>();
    for (PasskeyCredentialDescriptor descriptor : excludeCredentials) {
      exclude.add(descriptor.json());
    }
    json.put("excludeCredentials", exclude);
    Map<String, Object> selection = new LinkedHashMap<>();
    selection.put("residentKey", "required");
    selection.put("requireResidentKey", true);
    selection.put("userVerification", userVerification.value());
    json.put("authenticatorSelection", selection);
    json.put("extensions", Map.of("credProps", true));
    json.put("hints", List.of());
    return Json.write(json);
  }
}
