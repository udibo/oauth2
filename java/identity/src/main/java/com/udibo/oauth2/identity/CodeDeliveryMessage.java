package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.time.Instant;
import java.util.Objects;

/**
 * What a {@link CodeDeliveryHook} receives for one message. There is no URL: a one-time code is
 * typed in, not clicked.
 *
 * @param to the recipient: an email address or phone number
 * @param code the one-time code to put in the message body
 * @param subject the subject the code signs in, typically a user id
 * @param expiresAt when the code expires
 */
public record CodeDeliveryMessage(String to, Secret code, String subject, Instant expiresAt) {
  /**
   * Checks the fields.
   *
   * @param to the recipient
   * @param code the one-time code
   * @param subject the subject the code signs in
   * @param expiresAt when the code expires
   */
  public CodeDeliveryMessage {
    Objects.requireNonNull(to, "to");
    Objects.requireNonNull(code, "code");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(expiresAt, "expiresAt");
  }
}
