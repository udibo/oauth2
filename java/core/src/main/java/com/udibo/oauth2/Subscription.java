package com.udibo.oauth2;

/**
 * Stops delivery of session events when closed. Use try-with-resources for a scoped listener or
 * keep this handle until the service shuts down. An event already queued can still arrive after the
 * subscription closes.
 */
@FunctionalInterface
public interface Subscription extends AutoCloseable, Runnable {
  /** Stops delivery. Repeated calls have no effect. */
  @Override
  void close();

  /** Stops delivery for callers that retain the handle as a runnable. */
  @Override
  default void run() {
    close();
  }
}
