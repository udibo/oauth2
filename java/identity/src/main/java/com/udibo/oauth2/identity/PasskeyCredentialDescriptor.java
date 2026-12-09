package com.udibo.oauth2.identity;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * A credential a ceremony excludes or allows, as the browser's options name it.
 *
 * @param id the credential id, base64url
 * @param transports the transport hints
 */
public record PasskeyCredentialDescriptor(String id, List<String> transports) {
  /** Checks the fields. */
  public PasskeyCredentialDescriptor {
    Objects.requireNonNull(id, "id");
    transports = List.copyOf(transports);
  }

  static PasskeyCredentialDescriptor of(Passkey passkey) {
    return new PasskeyCredentialDescriptor(passkey.credentialId(), passkey.transports());
  }

  Map<String, Object> json() {
    Map<String, Object> json = new LinkedHashMap<>();
    json.put("id", id);
    json.put("type", "public-key");
    json.put("transports", transports);
    return json;
  }
}
