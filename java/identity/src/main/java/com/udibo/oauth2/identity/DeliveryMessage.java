package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.time.Instant;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What a {@link DeliveryHook} receives for one message.
 *
 * @param to the recipient: an email address or phone number
 * @param url the ready-to-use action link, already carrying the token; {@code null} when the app
 *     builds its own link from {@code token}
 * @param token the raw token, for apps that compose their own URL or message
 * @param subject the subject the token acts on, typically a user id
 * @param expiresAt when the token expires
 * @param binding the browser binding a sign-in link carries, or {@code null}; {@code url} already
 *     includes it
 */
public record DeliveryMessage(
    String to,
    @Nullable String url,
    Secret token,
    String subject,
    Instant expiresAt,
    @Nullable String binding) {
  /**
   * Checks the fields.
   *
   * @param to the recipient
   * @param url the action link, or {@code null}
   * @param token the raw token
   * @param subject the subject the token acts on
   * @param expiresAt when the token expires
   * @param binding the sign-in link binding, or {@code null}
   */
  public DeliveryMessage {
    Objects.requireNonNull(to, "to");
    Objects.requireNonNull(token, "token");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(expiresAt, "expiresAt");
  }
}
