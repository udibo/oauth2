package bff

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/udibo/oauth2/go"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCookieSessionRotationAcrossHandlers(t *testing.T) {
	ctx := t.Context()
	clock := func() time.Time { return time.Unix(20, 0) }
	keys, err := NewCookieKeys([][]byte{[]byte("session test key with sufficient entropy")}, "tests", clock)
	if err != nil {
		t.Fatal(err)
	}
	config := EncryptedCookieOptions{Keys: keys, Uses: NewMemoryCookieUses(clock)}
	var mu sync.Mutex
	var rotated []string
	write := func(cookie string) { mu.Lock(); defer mu.Unlock(); rotated = append(rotated, cookie) }
	store := cookieSessions{EncryptedCookieOptions: config, maxAge: time.Hour, write: write}
	s := Session{Tokens: TokenBundle{AccessToken: oauth2.MustSecret("access"), TokenType: "Bearer"}, RefreshToken: oauth2.MustSecret("first"), CreatedAt: clock().UnixMilli()}
	cookie, err := store.Create(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(cookie)
	if err != nil {
		t.Fatal(err)
	}
	padded := base64.URLEncoding.EncodeToString(raw)
	var rotations atomic.Int32
	var workers sync.WaitGroup
	for i := range 16 {
		workers.Go(func() {
			input := cookie
			if i%2 != 0 {
				input = padded
			}
			other := cookieSessions{EncryptedCookieOptions: config, maxAge: time.Hour, write: write}
			err := other.WithRefreshLock(ctx, input, func(lease SessionLease) error {
				v, err := lease.Read(ctx)
				if err != nil {
					return err
				}
				if v.RefreshToken.Expose() != "first" {
					t.Error("unexpected original refresh token")
				}
				rotations.Add(1)
				v.RefreshToken = oauth2.MustSecret("second")
				return lease.Update(ctx, *v)
			})
			if err != nil && !errors.Is(err, ErrSession) {
				t.Error(err)
			}
		})
	}
	workers.Wait()
	if rotations.Load() != 1 || len(rotated) != 1 {
		t.Fatal("rotation count", rotations.Load(), len(rotated))
	}
	for _, old := range []string{padded, cookie} {
		if v, err := store.Read(ctx, old); err != nil || v != nil {
			t.Fatal("spent cookie was accepted", err)
		}
	}
	got, err := store.Read(ctx, rotated[0])
	if err != nil || got == nil || got.RefreshToken.Expose() != "second" {
		t.Fatal("missing replacement session", err)
	}
	got.Tokens.AccessToken = oauth2.MustSecret(strings.Repeat("s", 5000))
	if err := store.Update(ctx, rotated[0], *got); err == nil {
		t.Fatal("oversized replacement unexpectedly fit")
	}
	if v, err := store.Read(ctx, rotated[0]); err != nil || v != nil {
		t.Fatal("failed sealing left the old token reusable", err)
	}
}

func TestSealedPendingRecordsAreConsumedOnce(t *testing.T) {
	ctx := t.Context()
	clock := func() time.Time { return time.Unix(30, 0) }
	keys, err := NewCookieKeys([][]byte{[]byte("shared pending request test key with adequate length")}, "", clock)
	if err != nil {
		t.Fatal(err)
	}
	config := EncryptedCookieOptions{Keys: keys, Uses: NewMemoryCookieUses(clock)}
	start := cookieRequests{EncryptedCookieOptions: config, rows: map[string]Pending{}}
	if err := start.Set(ctx, "bound-key", Pending{CodeVerifier: oauth2.MustSecret("verifier"), CreatedAt: clock().UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	sealed, err := keys.SealPending(start.rows)
	if err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var workers sync.WaitGroup
	for range 16 {
		workers.Go(func() {
			rows, err := keys.OpenPending(sealed)
			if err != nil {
				t.Error(err)
				return
			}
			adapter := cookieRequests{EncryptedCookieOptions: config, rows: rows}
			v, err := adapter.Take(ctx, "bound-key")
			if err != nil {
				t.Error(err)
			}
			if v != nil {
				wins.Add(1)
			}
		})
	}
	workers.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d callbacks claimed the same request", wins.Load())
	}
}

func TestCookieUseCancellationAndExpiry(t *testing.T) {
	clock := func() time.Time { return time.Unix(30, 0) }
	uses := NewMemoryCookieUses(clock)
	if err := uses.Use(t.Context(), [32]byte{}, clock(), func() bool { t.Error("ran at expiry"); return true }); !errors.Is(err, ErrSession) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := uses.Use(ctx, [32]byte{}, clock().Add(time.Hour), func() bool { t.Error("ran after cancellation"); return true }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestSealedPendingCustomDeadline(t *testing.T) {
	now := time.Unix(30, 0)
	clock := func() time.Time { return now }
	keys, err := NewCookieKeys([][]byte{[]byte("shared pending request test key with adequate length")}, "", clock)
	if err != nil {
		t.Fatal(err)
	}
	end := now.Add(20 * time.Minute).UnixMilli()
	sealed, err := keys.SealPending(map[string]Pending{"state": {CodeVerifier: oauth2.MustSecret("verifier"), CreatedAt: now.UnixMilli(), ExpiresAt: &end}})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(15 * time.Minute)
	rows, err := keys.OpenPending(sealed)
	if err != nil || rows["state"].CodeVerifier.Expose() == "" {
		t.Fatal("cleared live pending cookie", err)
	}
	config := EncryptedCookieOptions{Keys: keys, Uses: NewMemoryCookieUses(clock)}
	for i := 0; i < 2; i++ {
		rows, err = keys.OpenPending(sealed)
		if err != nil {
			t.Fatal(err)
		}
		requests := cookieRequests{EncryptedCookieOptions: config, rows: rows}
		record, err := requests.Take(t.Context(), "state")
		if err != nil || (record != nil) != (i == 0) {
			t.Fatal("incorrect replay boundary", i, err)
		}
	}
	now = time.UnixMilli(end)
	rows, err = keys.OpenPending(sealed)
	if err != nil || len(rows) != 0 {
		t.Fatal("accepted at custom expiry", err)
	}
}

func TestSharedSessionAttachment(t *testing.T) {
	now := time.Unix(100, 0)
	s, err := NewMemorySessionStore(func() time.Time { return now }, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	v := Session{CreatedAt: now.UnixMilli(), User: map[string]json.RawMessage{"sub": json.RawMessage(`"user"`)}, Tokens: TokenBundle{AccessToken: oauth2.MustSecret("first")}}
	id, err := s.Create(t.Context(), v)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	v.CreatedAt = now.UnixMilli()
	v.Tokens.AccessToken = oauth2.MustSecret("updated")
	got, err := s.Attach(t.Context(), id, v)
	if err != nil || got != id {
		t.Fatal("cookie identity changed", err)
	}
	live, err := s.Read(t.Context(), id)
	if err != nil || live.CreatedAt == v.CreatedAt || live.Tokens.AccessToken.Expose() != "updated" {
		t.Fatal("attachment lifetime or credential mismatch", err)
	}
	v.User["sub"] = json.RawMessage(`"other"`)
	if _, err = s.Attach(t.Context(), id, v); !errors.Is(err, ErrSession) {
		t.Fatal("different subject attached", err)
	}
	now = now.Add(time.Hour)
	if _, err = s.Attach(t.Context(), id, v); !errors.Is(err, ErrSession) {
		t.Fatal("expired session restored", err)
	}
}
