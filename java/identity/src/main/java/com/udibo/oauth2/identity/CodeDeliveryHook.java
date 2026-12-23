package com.udibo.oauth2.identity;

/** An app-supplied transport for one-time sign-in codes. */
@FunctionalInterface
public interface CodeDeliveryHook {
  /**
   * Sends a code.
   *
   * @param message the message
   * @throws Exception when the code could not be sent; the flow traps it, invalidates the code and
   *     still gives its uniform answer
   */
  void deliver(CodeDeliveryMessage message) throws Exception;
}
