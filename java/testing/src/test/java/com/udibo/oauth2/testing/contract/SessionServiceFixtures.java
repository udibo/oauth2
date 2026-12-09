package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.identity.ListableSessionService;
import com.udibo.oauth2.identity.SessionSummary;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;

/** A server-side session table for the session-service contract tests. */
final class SessionServiceFixtures {
  private SessionServiceFixtures() {}

  private record Entry(String userId, SessionSummary summary, SessionServiceFixture.State state) {}

  static final class Table implements ListableSessionService {
    private final ReentrantLock lock = new ReentrantLock();
    private final Map<String, Entry> sessions = new LinkedHashMap<>();

    void add(String userId, SessionSummary summary, SessionServiceFixture.State state) {
      lock.lock();
      try {
        sessions.put(summary.id(), new Entry(userId, summary, state));
      } finally {
        lock.unlock();
      }
    }

    boolean isLive(String sessionId) {
      lock.lock();
      try {
        Entry entry = sessions.get(sessionId);
        return entry != null && entry.state() == SessionServiceFixture.State.LIVE;
      } finally {
        lock.unlock();
      }
    }

    @Override
    public int revokeAllByUser(String userId) {
      return revoke(userId, null);
    }

    @Override
    public int revokeOthers(String userId, String keepSessionId) {
      return revoke(userId, keepSessionId);
    }

    private int revoke(String userId, String keep) {
      lock.lock();
      try {
        int revoked = 0;
        for (Map.Entry<String, Entry> e : sessions.entrySet()) {
          Entry entry = e.getValue();
          if (entry.userId().equals(userId)
              && entry.state() == SessionServiceFixture.State.LIVE
              && !e.getKey().equals(keep)) {
            e.setValue(new Entry(userId, entry.summary(), SessionServiceFixture.State.REVOKED));
            revoked++;
          }
        }
        return revoked;
      } finally {
        lock.unlock();
      }
    }

    @Override
    public List<SessionSummary> listByUser(String userId) {
      lock.lock();
      try {
        List<SessionSummary> rows = new ArrayList<>();
        for (Entry entry : sessions.values()) {
          if (entry.userId().equals(userId) && entry.state() == SessionServiceFixture.State.LIVE) {
            rows.add(entry.summary());
          }
        }
        rows.sort(Comparator.comparing(SessionSummary::lastSeenAt).reversed());
        return rows;
      } finally {
        lock.unlock();
      }
    }
  }

  static SessionServiceFixture<Table> fixture() {
    Table table = new Table();
    return new SessionServiceFixture<>() {
      @Override
      public Table service() {
        return table;
      }

      @Override
      public String userId() {
        return "user-1";
      }

      @Override
      public String otherUserId() {
        return "user-2";
      }

      @Override
      public String sessionId(int sequence) {
        return "session-" + sequence;
      }

      @Override
      public void addSession(String userId, SessionSummary summary, State state) {
        table.add(userId, summary, state);
      }

      @Override
      public boolean isLive(String sessionId) {
        return table.isLive(sessionId);
      }
    };
  }
}
