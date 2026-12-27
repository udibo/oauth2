package contracttest

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/udibo/oauth2/go"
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

// BFFSessions runs the shared BFF session store contracts. fresh returns an
// empty store and a function that advances its clock.
func BFFSessions(t *testing.T, fresh func(*testing.T) (BFFSessionStore, func(time.Duration))) {
	run := func(id string, f func(*testing.T, BFFSessionStore, func(time.Duration))) {
		t.Run("[contract:"+id+"]", func(t *testing.T) { s, advance := fresh(t); f(t, s, advance) })
	}
	value := func(user string) bff.Session {
		return bff.Session{Tokens: bff.TokenBundle{AccessToken: oauth2.MustSecret("opaque"), TokenType: "Bearer"}, User: map[string]json.RawMessage{"sub": json.RawMessage(`"` + user + `"`)}, CreatedAt: time.UnixMilli(1000000), UpdatedAt: time.UnixMilli(1000000)}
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
				if got := read(t, s, c); got == nil || !reflect.DeepEqual(got.Stored(), v.Stored()) {
					t.Fatal("session round-trip")
				}
			case "preserves-createdat-which-carries-sessions", "update-reflects-changes-subsequent-read":
				start := v.CreatedAt
				v.UpdatedAt = v.UpdatedAt.Add(time.Millisecond)
				v.Tokens.AccessToken = oauth2.MustSecret("new")
				if err := s.Update(ctx, c, v); err != nil {
					t.Fatal(err)
				}
				got := read(t, s, c)
				if got == nil || !got.CreatedAt.Equal(start) || !got.UpdatedAt.Equal(v.UpdatedAt) || got.Tokens.AccessToken.Expose() != "new" {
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
				v.Tokens.AccessToken = oauth2.MustSecret("rotated")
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
					if got == nil || got.Tokens.AccessToken.Expose() != "opaque" {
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
				if got == nil || got.Tokens.AccessToken.Expose() != "rotated" {
					t.Fatal("lease update lost")
				}
			}
			if read(t, s, other) == nil {
				t.Fatal("affected unrelated session")
			}
		})
	}
	sessionFactory := func(t *testing.T) SessionFixture {
		store, advance := fresh(t)
		now := time.Unix(1000, 0)
		cookies := map[string]string{}
		return SessionFixture{Revocation: store, Listing: store, User: "u", OtherUser: "v", Clock: func() time.Time { return now },
			Seed: func(ctx context.Context, user string, summary identity.SessionSummary, state SessionState) (string, error) {
				session := value(user)
				session.CreatedAt = summary.CreatedAt
				session.UpdatedAt = summary.LastSeenAt
				if state == SessionExpired {
					session.CreatedAt = now.Add(-store.MaxAge() + time.Millisecond)
				}
				cookie, err := store.Create(ctx, session)
				if err != nil {
					return "", err
				}
				rows, err := store.ListSessions(ctx, user)
				if err != nil {
					return "", err
				}
				for _, r := range rows {
					if _, seen := cookies[r.ID]; seen {
						continue
					}
					if r.ID == cookie {
						return "", errors.New("session display exposes a credential")
					}
					cookies[r.ID] = cookie
					switch state {
					case SessionExpired:
						advance(time.Millisecond)
						now = now.Add(time.Millisecond)
					case SessionRevoked, SessionIdleTimedOut:
						err = store.Destroy(ctx, cookie)
					}
					return r.ID, err
				}
				return "", errors.New("no display ID for seeded session")
			},
			IsLive: func(ctx context.Context, id string) (bool, error) {
				v, e := store.Read(ctx, cookies[id])
				return v != nil, e
			},
		}
	}
	RevocableSessions(t, sessionFactory)
	ListableSessions(t, sessionFactory)
}
