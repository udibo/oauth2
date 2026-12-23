package bff_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
)

func memorySession(sub string, created time.Time) bff.Session {
	return bff.Session{Tokens: bff.TokenBundle{AccessToken: oauth2.MustSecret("access"), TokenType: "Bearer"}, User: map[string]json.RawMessage{"sub": json.RawMessage(`"` + sub + `"`)}, CreatedAt: created.UnixMilli()}
}

func TestNewMemorySessionStoreRequiresAClockAndLifetime(t *testing.T) {
	if _, err := bff.NewMemorySessionStore(nil, time.Hour); err == nil {
		t.Error("nil clock accepted")
	}
	if _, err := bff.NewMemorySessionStore(time.Now, 0); err == nil {
		t.Error("zero lifetime accepted")
	}
}

func TestMemorySessionStoreRefusesSessionsItCannotKeep(t *testing.T) {
	now := time.Unix(1000, 0)
	s, _ := bff.NewMemorySessionStore(func() time.Time { return now }, time.Hour)
	for name, v := range map[string]bff.Session{
		"no access token": {User: map[string]json.RawMessage{"sub": json.RawMessage(`"a"`)}, CreatedAt: now.UnixMilli()},
		"created later":   memorySession("a", now.Add(time.Second)),
		"already expired": memorySession("a", now.Add(-time.Hour)),
	} {
		if _, err := s.Create(t.Context(), v); !errors.Is(err, bff.ErrSession) {
			t.Error(name, err)
		}
	}
	cookie, err := s.Create(t.Context(), memorySession("a", now))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(t.Context(), cookie, memorySession("b", now)); !errors.Is(err, bff.ErrSession) {
		t.Error("update changed the subject", err)
	}
	if err := s.Update(t.Context(), "missing", memorySession("a", now)); !errors.Is(err, bff.ErrSession) {
		t.Error("update of a missing session", err)
	}
	if got, err := s.Read(t.Context(), "missing"); got != nil || err != nil {
		t.Error("read of a missing session", got, err)
	}
	for name, next := range map[string]bff.Session{"other subject": memorySession("b", now), "no token": {User: memorySession("a", now).User}} {
		if _, err := s.Attach(t.Context(), cookie, next); !errors.Is(err, bff.ErrSession) {
			t.Error("attach", name, err)
		}
	}
	if n, err := s.RevokeAllByUser(t.Context(), ""); n != 0 || err != nil {
		t.Error("revoke without a user", n, err)
	}
	if list, err := s.ListSessions(t.Context(), ""); len(list) != 0 || err != nil {
		t.Error("list without a user", list, err)
	}
	if got, err := s.Read(t.Context(), cookie); got == nil || err != nil {
		t.Fatal("refusals changed the session", err)
	}
}

func TestMemorySessionStoreHonoursCancelledContexts(t *testing.T) {
	now := time.Unix(1000, 0)
	s, _ := bff.NewMemorySessionStore(func() time.Time { return now }, time.Hour)
	cookie, err := s.Create(t.Context(), memorySession("a", now))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, createErr := s.Create(ctx, memorySession("a", now))
	_, readErr := s.Read(ctx, cookie)
	_, revokeErr := s.RevokeOthers(ctx, "a", "")
	_, listErr := s.ListSessions(ctx, "a")
	lockErr := s.WithRefreshLock(ctx, cookie, func(bff.SessionLease) error { return nil })
	for name, err := range map[string]error{"create": createErr, "read": readErr, "update": s.Update(ctx, cookie, memorySession("a", now)), "destroy": s.Destroy(ctx, cookie), "revoke": revokeErr, "list": listErr, "lock": lockErr} {
		if !errors.Is(err, context.Canceled) {
			t.Error(name, err)
		}
	}
	err = s.WithRefreshLock(t.Context(), cookie, func(l bff.SessionLease) error {
		if _, err := l.Read(ctx); !errors.Is(err, context.Canceled) {
			t.Error("lease read", err)
		}
		if err := l.Update(ctx, memorySession("a", now)); !errors.Is(err, context.Canceled) {
			t.Error("lease update", err)
		}
		if err := l.Destroy(ctx); !errors.Is(err, context.Canceled) {
			t.Error("lease destroy", err)
		}
		waiting, stop := context.WithTimeout(t.Context(), 10*time.Millisecond)
		defer stop()
		if err := s.WithRefreshLock(waiting, cookie, func(bff.SessionLease) error { return nil }); !errors.Is(err, context.DeadlineExceeded) {
			t.Error("second lock holder", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Read(t.Context(), cookie); got == nil {
		t.Fatal("cancelled calls changed the session")
	}
}

func TestMemorySessionLeaseEndsWithItsCallback(t *testing.T) {
	now := time.Unix(1000, 0)
	s, _ := bff.NewMemorySessionStore(func() time.Time { return now }, time.Hour)
	cookie, _ := s.Create(t.Context(), memorySession("a", now))
	var kept bff.SessionLease
	if err := s.WithRefreshLock(t.Context(), cookie, func(l bff.SessionLease) error { kept = l; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := kept.Read(t.Context()); !errors.Is(err, bff.ErrSession) {
		t.Error("read after release", err)
	}
	if err := kept.Update(t.Context(), memorySession("a", now)); !errors.Is(err, bff.ErrSession) {
		t.Error("update after release", err)
	}
	if err := kept.Destroy(t.Context()); !errors.Is(err, bff.ErrSession) {
		t.Error("destroy after release", err)
	}
	if err := s.WithRefreshLock(t.Context(), "missing", func(bff.SessionLease) error { return nil }); !errors.Is(err, bff.ErrSession) {
		t.Error("lock of a missing session", err)
	}
	if _, err := s.Attach(t.Context(), "missing", memorySession("a", now)); !errors.Is(err, bff.ErrSession) {
		t.Error("attach to a missing session", err)
	}
}
