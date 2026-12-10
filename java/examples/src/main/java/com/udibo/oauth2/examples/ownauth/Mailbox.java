package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.DeliveryHook;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The example's "mailer": prints each link to the console and keeps it for the tests. A real app
 * sends mail in the delivery hooks instead; everything else stays the same.
 */
public final class Mailbox {
  /**
   * A link the identity service sent.
   *
   * @param kind {@code password-reset} or {@code email-verification}
   * @param to the recipient
   * @param url the link
   * @param token the raw token in it
   */
  public record SentLink(String kind, String to, String url, Secret token) {}

  private final ReentrantLock lock = new ReentrantLock();
  private final List<SentLink> sent = new ArrayList<>();

  /** An empty mailbox. */
  public Mailbox() {}

  /**
   * Every link sent so far.
   *
   * @return the links, oldest first
   */
  public List<SentLink> sent() {
    lock.lock();
    try {
      return List.copyOf(sent);
    } finally {
      lock.unlock();
    }
  }

  /**
   * A delivery hook recording {@code kind}.
   *
   * @param kind the kind of link
   * @return the hook
   */
  public DeliveryHook hook(String kind) {
    return message -> {
      String url = message.url() == null ? "" : message.url();
      // The console is the example's outbox.
      System.out.println("[" + kind + "] link for " + message.to() + ":\n  " + url);
      lock.lock();
      try {
        sent.add(new SentLink(kind, message.to(), url, message.token()));
      } finally {
        lock.unlock();
      }
    };
  }
}
