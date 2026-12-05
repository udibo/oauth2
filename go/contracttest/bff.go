package contracttest

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/bff"
	"github.com/udibo/oauth2/go/identity"
)

// BFFSessionStore supplies the session, revocation and listing contracts for
// a bounded stateful adapter. The factory's clock starts at Unix second 1000.
type BFFSessionStore interface {
	bff.SessionStore
	identity.RevocableSessions
	identity.ListableSessions
	MaxAge() time.Duration
}

func BFFSessions(t *testing.T, fresh func(*testing.T) (BFFSessionStore, func(time.Duration))) {
	run := func(id string, f func(*testing.T, BFFSessionStore, func(time.Duration))) {
		t.Run("[contract:"+id+"]", func(t *testing.T) { s, advance := fresh(t); f(t, s, advance) })
	}
	value := func(user string) bff.Session {
		return bff.Session{Tokens: bff.TokenBundle{AccessToken: "opaque", TokenType: "Bearer"}, User: map[string]json.RawMessage{"sub": json.RawMessage(`"` + user + `"`)}, CreatedAt: 1000000, UpdatedAt: 1000000}
	}
	create := func(t *testing.T, s BFFSessionStore, v bff.Session) string {
		t.Helper()
		cookie, err := s.Create(t.Context(), v)
		if err != nil || cookie == "" {
			t.Fatal("session creation", err)
		}
		return cookie
	}
	read := func(t *testing.T, s BFFSessionStore, c string) *bff.Session {
		t.Helper()
		v, err := s.Read(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	list := func(t *testing.T, s BFFSessionStore, user string) []identity.SessionSummary {
		t.Helper()
		rows, err := s.ListSessions(t.Context(), user)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	for _, id := range []string{"create-returns-non-empty-cookie", "read-returns-null-unknown-cookie", "create-read-round-trips-session", "preserves-createdat-which-carries-sessions", "update-reflects-changes-subsequent-read", "destroy-removes-session", "never-advertises-max-age-without", "reports-max-age-was-built", "stops-reading-session-older-than"} {
		run("session-store/"+id, func(t *testing.T, s BFFSessionStore, advance func(time.Duration)) {
			ctx := t.Context()
			v := value("user")
			c := create(t, s, v)
			switch id {
			case "create-returns-non-empty-cookie":
				return
			case "read-returns-null-unknown-cookie":
				if read(t, s, "missing") != nil {
					t.Fatal("invented session")
				}
			case "create-read-round-trips-session":
				if !reflect.DeepEqual(read(t, s, c), &v) {
					t.Fatal("session round-trip")
				}
			case "preserves-createdat-which-carries-sessions", "update-reflects-changes-subsequent-read":
				start := v.CreatedAt
				v.UpdatedAt++
				v.Tokens.AccessToken = "new"
				if err := s.Update(ctx, c, v); err != nil {
					t.Fatal(err)
				}
				got := read(t, s, c)
				if got == nil || got.CreatedAt != start || got.UpdatedAt != v.UpdatedAt || got.Tokens.AccessToken != "new" {
					t.Fatal("session update changed birth time or lost changes")
				}
			case "destroy-removes-session":
				if err := s.Destroy(ctx, c); err != nil || read(t, s, c) != nil {
					t.Fatal("destroy lost", err)
				}
			default:
				if s.MaxAge() != time.Hour {
					t.Fatal("expected factory's one-hour maximum")
				}
				advance(time.Hour - time.Millisecond)
				if read(t, s, c) == nil {
					t.Fatal("expired early")
				}
				advance(time.Millisecond)
				if read(t, s, c) != nil || s.Update(ctx, c, v) == nil {
					t.Fatal("expired session survived")
				}
			}
		})
	}
	for _, id := range []string{"withrefreshlock-runs-refresh-session-time", "withrefreshlock-does-not-hold-up", "withrefreshlock-runs-refresh-was-waiting", "withrefreshlock-releases-lock-refresh-throws"} {
		run("session-store/"+id, func(t *testing.T, s BFFSessionStore, _ func(time.Duration)) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			first := create(t, s, value("first"))
			second := first
			if id == "withrefreshlock-does-not-hold-up" {
				second = create(t, s, value("second"))
			}
			held, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unlock := func() { once.Do(func() { close(release) }) }
			defer unlock()
			marker := errors.New("refresh failed")
			firstDone := make(chan error, 1)
			var active atomic.Int32
			go func() {
				firstDone <- s.WithRefreshLock(ctx, first, func(bff.SessionLease) error {
					active.Add(1)
					defer active.Add(-1)
					close(held)
					select {
					case <-release:
					case <-ctx.Done():
					}
					return marker
				})
			}()
			select {
			case <-held:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			waiting := make(chan struct{})
			secondDone := make(chan error, 1)
			go func() {
				close(waiting)
				secondDone <- s.WithRefreshLock(ctx, second, func(bff.SessionLease) error {
					if first == second && active.Load() != 0 {
						return errors.New("overlapping refresh of one session")
					}
					return nil
				})
			}()
			<-waiting
			if id == "withrefreshlock-does-not-hold-up" {
				if err := <-secondDone; err != nil {
					t.Fatal(err)
				}
				unlock()
			} else {
				unlock()
				if err := <-secondDone; err != nil {
					t.Fatal(err)
				}
			}
			if err := <-firstDone; !errors.Is(err, marker) {
				t.Fatal("refresh failure was lost", err)
			}
		})
	}
	for _, id := range []string{"withrefreshlock-lets-refresh-read-update", "withrefreshlock-lets-refresh-destroy-session", "withrefreshlock-passes-lease-writes-session", "withrefreshlocks-lease-refuses-write-or", "withrefreshlocks-lease-cannot-act-later", "withrefreshlocks-lease-destroys-session-only", "withrefreshlocks-lease-never-restores-destroyed"} {
		run("session-store/"+id, func(t *testing.T, s BFFSessionStore, _ func(time.Duration)) {
			ctx := t.Context()
			v := value("a")
			c := create(t, s, v)
			other := create(t, s, value("b"))
			var old bff.SessionLease
			err := s.WithRefreshLock(ctx, c, func(l bff.SessionLease) error {
				old = l
				v.Tokens.AccessToken = "rotated"
				switch id {
				case "withrefreshlock-lets-refresh-destroy-session", "withrefreshlocks-lease-destroys-session-only":
					return l.Destroy(ctx)
				case "withrefreshlocks-lease-never-restores-destroyed":
					if err := s.Destroy(ctx, c); err != nil {
						return err
					}
					if err := l.Update(ctx, v); err == nil {
						return errors.New("restored destroyed session")
					}
				default:
					got, err := l.Read(ctx)
					if err != nil {
						return err
					}
					if got == nil || got.Tokens.AccessToken != "opaque" {
						return errors.New("lease read other session")
					}
					return l.Update(ctx, v)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if old.Update(ctx, v) == nil || old.Destroy(ctx) == nil {
				t.Fatal("lease survived callback")
			}
			if id == "withrefreshlocks-lease-cannot-act-later" {
				if err := s.WithRefreshLock(ctx, c, func(bff.SessionLease) error {
					if old.Update(ctx, v) == nil || old.Destroy(ctx) == nil {
						return errors.New("old lease affected new holder")
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			got := read(t, s, c)
			switch id {
			case "withrefreshlock-lets-refresh-destroy-session", "withrefreshlocks-lease-destroys-session-only", "withrefreshlocks-lease-never-restores-destroyed":
				if got != nil {
					t.Fatal("session survived destruction")
				}
			default:
				if got == nil || got.Tokens.AccessToken != "rotated" {
					t.Fatal("lease update lost")
				}
			}
			if read(t, s, other) == nil {
				t.Fatal("affected unrelated session")
			}
		})
	}
	for _, id := range []string{"reports-zero-users-without-sessions", "revokes-all-selected-users-sessions", "keeps-only-selected-current-session", "foreign-keepsessionid-cannot-exempt-selected", "does-not-double-count-concurrent"} {
		run("revocable-session-service/"+id, func(t *testing.T, s BFFSessionStore, _ func(time.Duration)) {
			ctx := t.Context()
			a := create(t, s, value("u"))
			b := create(t, s, value("u"))
			other := create(t, s, value("v"))
			var n int
			var err error
			switch id {
			case "reports-zero-users-without-sessions":
				n, err = s.RevokeAllByUser(ctx, "missing")
				if n != 0 || err != nil {
					t.Fatal(n, err)
				}
				return
			case "keeps-only-selected-current-session":
				keep := list(t, s, "u")[0].ID
				n, err = s.RevokeOthers(ctx, "u", keep)
				rows := list(t, s, "u")
				if n != 1 || err != nil || len(rows) != 1 || rows[0].ID != keep || read(t, s, other) == nil {
					t.Fatal("wrong current session exemption")
				}
				return
			case "foreign-keepsessionid-cannot-exempt-selected":
				n, err = s.RevokeOthers(ctx, "u", list(t, s, "v")[0].ID)
			case "does-not-double-count-concurrent":
				var count atomic.Int32
				var wg sync.WaitGroup
				for range 8 {
					wg.Go(func() {
						got, e := s.RevokeAllByUser(ctx, "u")
						if e != nil {
							t.Error(e)
						}
						count.Add(int32(got))
					})
				}
				wg.Wait()
				n = int(count.Load())
			default:
				n, err = s.RevokeAllByUser(ctx, "u")
			}
			if err != nil || n != 2 || read(t, s, a) != nil || read(t, s, b) != nil || read(t, s, other) == nil {
				t.Fatal("wrong revocation set", n, err)
			}
			if again, err := s.RevokeAllByUser(ctx, "u"); err != nil || again != 0 {
				t.Fatal("revoked a session twice")
			}
		})
	}
	for _, id := range []string{"returns-empty-list-user-without", "lists-only-owners-live-sessions", "removes-revoked-sessions-from-authoritative"} {
		run("listable-session-service/"+id, func(t *testing.T, s BFFSessionStore, advance func(time.Duration)) {
			if id == "returns-empty-list-user-without" {
				if len(list(t, s, "unknown")) != 0 {
					t.Fatal("invented session")
				}
				return
			}
			a := create(t, s, value("u"))
			_ = create(t, s, value("v"))
			advance(time.Second)
			newer := value("u")
			newer.CreatedAt += 1000
			newer.UpdatedAt += 1000
			b := create(t, s, newer)
			rows := list(t, s, "u")
			if len(rows) != 2 || !rows[0].LastSeenAt.After(rows[1].LastSeenAt) || rows[0].ID == rows[1].ID || rows[0].ID == b || rows[1].ID == a {
				t.Fatal("list order, ownership, or public IDs")
			}
			if err := s.Destroy(t.Context(), b); err != nil {
				t.Fatal(err)
			}
			remaining := list(t, s, "u")
			if len(remaining) != 1 || remaining[0].ID != rows[1].ID {
				t.Fatal("listing retained revoked session")
			}
		})
	}
}
