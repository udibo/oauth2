package com.udibo.oauth2.identity;

/**
 * Receives {@link IdentityEvent}s for audit capture. A hook that throws is logged and never changes
 * the flow's answer; an {@link InterruptedException} is passed on.
 */
@FunctionalInterface
public interface IdentityEventHook {
  /**
   * Handles one event.
   *
   * @param event the event
   * @throws Exception when the hook fails; it is logged
   */
  void onEvent(IdentityEvent event) throws Exception;
}
