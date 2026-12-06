package bff

import (
	"context"
	"encoding/base64"
	"errors"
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
	s := Session{Tokens: TokenBundle{AccessToken: "access", TokenType: "Bearer"}, RefreshToken: "first", CreatedAt: clock().UnixMilli()}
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
				if v.RefreshToken != "first" {
					t.Error("unexpected original refresh token")
				}
				rotations.Add(1)
				v.RefreshToken = "second"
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
	if err != nil || got == nil || got.RefreshToken != "second" {
		t.Fatal("missing replacement session", err)
	}
	got.Tokens.AccessToken = strings.Repeat("s", 5000)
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
	if err := start.Set(ctx, "bound-key", Pending{CodeVerifier: "verifier", CreatedAt: clock().UnixMilli()}); err != nil {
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
