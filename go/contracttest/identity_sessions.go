package contracttest

import (
	"context"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

// SessionState describes a seeded session as the application would see it.
type SessionState string

const (
	// SessionLive is a session the application still accepts.
	SessionLive SessionState = "live"
	// SessionRevoked is a session the user or an administrator ended.
	SessionRevoked SessionState = "revoked"
	// SessionExpired is a session past its absolute lifetime.
	SessionExpired SessionState = "expired"
	// SessionIdleTimedOut is a session past its idle timeout.
	SessionIdleTimedOut SessionState = "idle-timed-out"
)

// SessionFixture supplies application-owned IDs and state transitions.
// Seed returns the stable, non-secret display ID. IsLive must check the
// credential the application would actually accept. Listing is needed only
// for ListableSessions. Register cleanup on the supplied testing.T.
type SessionFixture struct {
	Revocation      identity.RevocableSessions
	Listing         identity.ListableSessions
	User, OtherUser string
	Clock           func() time.Time
	Seed            func(context.Context, string, identity.SessionSummary, SessionState) (string, error)
	IsLive          func(context.Context, string) (bool, error)
}

func (f SessionFixture) seed(t *testing.T, user string, activity time.Duration, state SessionState) identity.SessionSummary {
	t.Helper()
	now := f.Clock()
	v := identity.SessionSummary{CreatedAt: now.Add(-time.Minute), LastSeenAt: now.Add(-activity), UserAgent: "contract-browser", Location: "Example City"}
	id, err := f.Seed(t.Context(), user, v, state)
	if err != nil || id == "" {
		t.Fatalf("seed session: %q, %v", id, err)
	}
	v.ID = id
	return v
}
func (f SessionFixture) live(t *testing.T, id string, want bool) {
	t.Helper()
	live, err := f.IsLive(t.Context(), id)
	if err != nil || live != want {
		t.Fatalf("session %q live = %v, want %v: %v", id, live, want, err)
	}
}
func (f SessionFixture) list(t *testing.T, user string) []identity.SessionSummary {
	t.Helper()
	rows, err := f.Listing.ListSessions(t.Context(), user)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// RevocableSessions exercises user scoping, idempotence and racing revocations.
func RevocableSessions(t *testing.T, fresh func(*testing.T) SessionFixture) {
	t.Helper()
	for _, id := range []string{"reports-zero-users-without-sessions", "revokes-all-selected-users-sessions", "keeps-only-selected-current-session", "foreign-keepsessionid-cannot-exempt-selected", "does-not-double-count-concurrent"} {
		t.Run("[contract:revocable-session-service/"+id+"]", func(t *testing.T) {
			f := fresh(t)
			if f.User == f.OtherUser {
				t.Fatal("fixture needs distinct owners")
			}
			ctx := t.Context()
			count := func(want int, n int, err error) {
				t.Helper()
				if n != want || err != nil {
					t.Fatalf("revoked %d, want %d: %v", n, want, err)
				}
			}
			if id == "reports-zero-users-without-sessions" {
				n, e := f.Revocation.RevokeAllByUser(ctx, f.User)
				count(0, n, e)
				n, e = f.Revocation.RevokeOthers(ctx, f.User, "unknown")
				count(0, n, e)
				return
			}
			a := f.seed(t, f.User, time.Second, SessionLive)
			b := f.seed(t, f.User, time.Second, SessionLive)
			c := f.seed(t, f.User, time.Second, SessionLive)
			other := f.seed(t, f.OtherUser, time.Second, SessionLive)
			var n int
			var err error
			keep := ""
			switch id {
			case "keeps-only-selected-current-session":
				keep = b.ID
			case "foreign-keepsessionid-cannot-exempt-selected":
				keep = other.ID
			}
			revoke := func() (int, error) {
				if keep != "" {
					return f.Revocation.RevokeOthers(ctx, f.User, keep)
				}
				return f.Revocation.RevokeAllByUser(ctx, f.User)
			}
			if id == "does-not-double-count-concurrent" {
				for _, v := range concurrent(t, 8, func(int) (int, error) { return revoke() }) {
					if v < 0 {
						t.Fatal("negative revocation count")
					}
					n += v
				}
			} else {
				n, err = revoke()
			}
			want := 3
			if keep == b.ID {
				want = 2
			}
			count(want, n, err)
			f.live(t, a.ID, false)
			f.live(t, b.ID, keep == b.ID)
			f.live(t, c.ID, false)
			f.live(t, other.ID, true)
			n, err = revoke()
			count(0, n, err)
		})
	}
}

// ListableSessions exercises authoritative display order, ended-session filtering
// and immediate removal after revocation. Summaries have no credential fields.
func ListableSessions(t *testing.T, fresh func(*testing.T) SessionFixture) {
	t.Helper()
	for _, id := range []string{"returns-empty-list-user-without", "lists-only-owners-live-sessions", "removes-revoked-sessions-from-authoritative"} {
		t.Run("[contract:listable-session-service/"+id+"]", func(t *testing.T) {
			f := fresh(t)
			if f.User == f.OtherUser {
				t.Fatal("fixture needs distinct owners")
			}
			if id == "returns-empty-list-user-without" {
				if len(f.list(t, f.User)) != 0 {
					t.Fatal("invented sessions")
				}
				return
			}
			oldest := f.seed(t, f.User, 30*time.Second, SessionLive)
			newest := f.seed(t, f.User, time.Second, SessionLive)
			other := f.seed(t, f.OtherUser, time.Second, SessionLive)
			if id == "lists-only-owners-live-sessions" {
				middle := f.seed(t, f.User, 2*time.Second, SessionLive)
				for _, state := range []SessionState{SessionRevoked, SessionExpired, SessionIdleTimedOut} {
					ended := f.seed(t, f.User, time.Second, state)
					f.live(t, ended.ID, false)
				}
				rows := f.list(t, f.User)
				if len(rows) != 3 {
					t.Fatal("unexpected live session count", len(rows))
				}
				for i, want := range []identity.SessionSummary{newest, middle, oldest} {
					got := rows[i]
					if got.ID != want.ID || !got.CreatedAt.Equal(want.CreatedAt) || !got.LastSeenAt.Equal(want.LastSeenAt) || got.UserAgent != "" && got.UserAgent != want.UserAgent || got.Location != "" && got.Location != want.Location {
						t.Fatal("incorrect session summary", got, want)
					}
				}
			} else {
				n, err := f.Revocation.RevokeOthers(t.Context(), f.User, oldest.ID)
				if n != 1 || err != nil {
					t.Fatal(n, err)
				}
				rows := f.list(t, f.User)
				if len(rows) != 1 || rows[0].ID != oldest.ID {
					t.Fatal("inaccurate surviving session list")
				}
				f.live(t, newest.ID, false)
				n, err = f.Revocation.RevokeAllByUser(t.Context(), f.User)
				if n != 1 || err != nil || len(f.list(t, f.User)) != 0 {
					t.Fatal("revoked session still listed", n, err)
				}
			}
			if rows := f.list(t, f.OtherUser); len(rows) != 1 || rows[0].ID != other.ID {
				t.Fatal("affected foreign user's sessions")
			}
		})
	}
}
