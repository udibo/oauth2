package com.udibo.oauth2.identity;

import org.jspecify.annotations.Nullable;

/** Delivers identity events so a failing hook never changes a flow's answer. */
final class IdentityEvents {
  private static final System.Logger LOG = System.getLogger("com.udibo.oauth2.identity");

  private IdentityEvents() {}

  /**
   * Hands an event to a hook, logging (by class name) anything it throws.
   *
   * @param hook the hook, or {@code null} for none
   * @param label the flow, for the log line
   * @param event the event
   * @throws InterruptedException when the thread is interrupted inside the hook
   */
  static void dispatch(@Nullable IdentityEventHook hook, String label, IdentityEvent event)
      throws InterruptedException {
    if (hook == null) {
      return;
    }
    try {
      hook.onEvent(event);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      LOG.log(
          System.Logger.Level.ERROR, "{0} onEvent hook failed: {1}", label, e.getClass().getName());
    }
  }
}
