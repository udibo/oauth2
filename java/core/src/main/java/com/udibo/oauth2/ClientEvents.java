package com.udibo.oauth2;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

/**
 * Delivers {@link ClientEvent}s to ordered subscribers. Delivery happens outside every lock, in
 * subscription order, to the listeners subscribed when the event was published. A listener may
 * unsubscribe itself, publish or call session methods: events it causes are queued behind the
 * current one, and only one thread delivers at a time. A listener that throws does not stop
 * delivery to the others. An event already queued may still reach a listener that unsubscribed.
 */
public final class ClientEvents {
  private record Delivery(ClientEvent event, List<Entry> listeners) {}

  /** One subscription; compared by identity, so one listener subscribed twice has two stops. */
  private static final class Entry {
    final Consumer<ClientEvent> listener;

    Entry(Consumer<ClientEvent> listener) {
      this.listener = listener;
    }
  }

  private final ReentrantLock lock = new ReentrantLock();
  private final List<Entry> listeners = new ArrayList<>();
  private final ArrayDeque<Delivery> queue = new ArrayDeque<>();
  private boolean delivering;

  /** Creates an event hub with no listeners. */
  public ClientEvents() {}

  /**
   * Adds a listener.
   *
   * @param listener receives each event published after this call
   * @return stops delivery to this listener; calling it again does nothing
   */
  public Subscription subscribe(Consumer<ClientEvent> listener) {
    Entry entry = new Entry(listener);
    lock.lock();
    try {
      listeners.add(entry);
    } finally {
      lock.unlock();
    }
    return () -> {
      lock.lock();
      try {
        listeners.remove(entry);
      } finally {
        lock.unlock();
      }
    };
  }

  /**
   * Delivers an event to the current listeners. Call it without holding an application lock.
   *
   * @param event the event
   */
  public void publish(ClientEvent event) {
    if (enqueue(List.of(event))) {
      drain();
    }
  }

  /** Queues events for the current listeners; true when the caller must drain. */
  boolean enqueue(List<ClientEvent> events) {
    lock.lock();
    try {
      if (!listeners.isEmpty()) {
        for (ClientEvent event : events) {
          queue.add(new Delivery(event, List.copyOf(listeners)));
        }
      }
      if (delivering || queue.isEmpty()) {
        return false;
      }
      delivering = true;
      return true;
    } finally {
      lock.unlock();
    }
  }

  void drain() {
    while (true) {
      Delivery next;
      lock.lock();
      try {
        next = queue.poll();
        if (next == null) {
          delivering = false;
          return;
        }
      } finally {
        lock.unlock();
      }
      for (Entry entry : next.listeners()) {
        try {
          entry.listener.accept(next.event());
        } catch (RuntimeException ignored) {
          // One listener's failure must not hide the event from the rest.
        } catch (Error e) {
          lock.lock();
          try {
            delivering = false;
          } finally {
            lock.unlock();
          }
          throw e;
        }
      }
    }
  }
}
