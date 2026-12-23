package com.udibo.oauth2.identity;

import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The browser's {@code navigator.credentials.get()} result, as {@code toJSON()} serializes it. Read
 * one with {@link #fromJson(String)}: every member defaults when missing or mistyped, so an
 * incomplete response verifies as {@link PasskeyVerifyFailureReason#INVALID} rather than failing to
 * parse.
 *
 * @param id the credential id, base64url
 * @param rawId the credential id again, base64url
 * @param type always {@code public-key}
 * @param clientDataJson the client data ({@code response.clientDataJSON}), base64url
 * @param authenticatorData the authenticator data, base64url
 * @param signature the signature, base64url
 * @param userHandle the {@code response.userHandle} member, whose absence and {@code null} mean
 *     different things
 * @param authenticatorAttachment {@code platform} or {@code cross-platform}, when the browser says
 */
public record PasskeyAuthenticationResponse(
    String id,
    String rawId,
    String type,
    String clientDataJson,
    String authenticatorData,
    String signature,
    UserHandle userHandle,
    @Nullable String authenticatorAttachment) {
  /**
   * Checks the fields.
   *
   * @param id the credential id
   * @param rawId the raw id
   * @param type the credential type
   * @param clientDataJson the client data
   * @param authenticatorData the authenticator data
   * @param signature the signature
   * @param userHandle the user handle member
   * @param authenticatorAttachment the attachment, or {@code null}
   */
  public PasskeyAuthenticationResponse {
    Objects.requireNonNull(id, "id");
    Objects.requireNonNull(rawId, "rawId");
    Objects.requireNonNull(type, "type");
    Objects.requireNonNull(clientDataJson, "clientDataJson");
    Objects.requireNonNull(authenticatorData, "authenticatorData");
    Objects.requireNonNull(signature, "signature");
    Objects.requireNonNull(userHandle, "userHandle");
  }

  /**
   * Reads the browser's JSON. Client extension results are not read. A {@code userHandle} that is
   * neither a string nor {@code null} reads as {@code null}, which never verifies.
   *
   * @param json the JSON text
   * @return the response
   * @throws IllegalArgumentException when the text is not a JSON object
   */
  public static PasskeyAuthenticationResponse fromJson(String json) {
    Map<?, ?> object = PasskeyResponses.object(json);
    Map<?, ?> response = PasskeyResponses.member(object, "response");
    UserHandle userHandle;
    if (!response.containsKey("userHandle")) {
      userHandle = UserHandle.ABSENT;
    } else if (response.get("userHandle") instanceof String handle) {
      userHandle = new UserHandle.Present(handle);
    } else {
      userHandle = UserHandle.NULL;
    }
    return new PasskeyAuthenticationResponse(
        PasskeyResponses.string(object, "id"),
        PasskeyResponses.string(object, "rawId"),
        PasskeyResponses.string(object, "type"),
        PasskeyResponses.string(response, "clientDataJSON"),
        PasskeyResponses.string(response, "authenticatorData"),
        PasskeyResponses.string(response, "signature"),
        userHandle,
        PasskeyResponses.optionalString(object, "authenticatorAttachment"));
  }

  /** The {@code userHandle} member of an assertion response. */
  public sealed interface UserHandle {
    /** The member is absent. */
    UserHandle ABSENT = new Absent();

    /** The member is {@code null}. */
    UserHandle NULL = new JsonNull();

    /** The member is absent: the passkey's own user is assumed. */
    record Absent() implements UserHandle {}

    /** The member is {@code null}, which never verifies. */
    record JsonNull() implements UserHandle {}

    /**
     * The user handle. An empty one is treated as absent; any other must be the passkey user's id,
     * base64url-encoded.
     *
     * @param value the user handle, base64url
     */
    record Present(String value) implements UserHandle {
      /**
       * Checks the field.
       *
       * @param value the user handle, base64url
       */
      public Present {
        Objects.requireNonNull(value, "value");
      }
    }
  }
}
