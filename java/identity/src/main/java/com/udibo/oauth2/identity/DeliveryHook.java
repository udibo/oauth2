package com.udibo.oauth2.identity;

/**
 * An app-supplied transport for one kind of link message (SMTP, SES and so on). The library owns
 * the token's lifecycle; the app owns sending it.
 */
@FunctionalInterface
public interface DeliveryHook {
  /**
   * Sends a message.
   *
   * @param message the message
   * @throws Exception when the message could not be sent; the flow traps it, invalidates the token
   *     and still gives its uniform answer
   */
  void deliver(DeliveryMessage message) throws Exception;
}
