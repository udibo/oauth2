package com.udibo.oauth2.identity;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The browser's {@code navigator.credentials.create()} result, as {@code toJSON()} serializes it.
 * Read one with {@link #fromJson(String)}: every member defaults when missing or mistyped, so an
 * incomplete response verifies as {@link PasskeyRegistrationFailureReason#INVALID} rather than
 * failing to parse.
 *
 * @param id the credential id, base64url
 * @param rawId the credential id again, base64url
 * @param type always {@code public-key}
 * @param clientDataJson the client data ({@code response.clientDataJSON}), base64url
 * @param attestationObject the attestation object, base64url
 * @param transports the transport hints the browser reported
 * @param authenticatorAttachment {@code platform} or {@code cross-platform}, when the browser says
 */
public record PasskeyRegistrationResponse(
    String id,
    String rawId,
    String type,
    String clientDataJson,
    String attestationObject,
    List<String> transports,
    @Nullable String authenticatorAttachment) {
  /**
   * Checks the fields.
   *
   * @param id the credential id
   * @param rawId the raw id
   * @param type the credential type
   * @param clientDataJson the client data
   * @param attestationObject the attestation object
   * @param transports the transport hints
   * @param authenticatorAttachment the attachment, or {@code null}
   */
  public PasskeyRegistrationResponse {
    Objects.requireNonNull(id, "id");
    Objects.requireNonNull(rawId, "rawId");
    Objects.requireNonNull(type, "type");
    Objects.requireNonNull(clientDataJson, "clientDataJson");
    Objects.requireNonNull(attestationObject, "attestationObject");
    transports = List.copyOf(transports);
  }

  /**
   * Reads the browser's JSON. Client extension results are not read.
   *
   * @param json the JSON text
   * @return the response
   * @throws IllegalArgumentException when the text is not a JSON object
   */
  public static PasskeyRegistrationResponse fromJson(String json) {
    Map<?, ?> object = PasskeyResponses.object(json);
    Map<?, ?> response = PasskeyResponses.member(object, "response");
    return new PasskeyRegistrationResponse(
        PasskeyResponses.string(object, "id"),
        PasskeyResponses.string(object, "rawId"),
        PasskeyResponses.string(object, "type"),
        PasskeyResponses.string(response, "clientDataJSON"),
        PasskeyResponses.string(response, "attestationObject"),
        PasskeyResponses.strings(response, "transports"),
        PasskeyResponses.optionalString(object, "authenticatorAttachment"));
  }
}
