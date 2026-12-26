package identity_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/contracttest"
	"github.com/udibo/oauth2/go/identity"
)

func TestProtectionStores(t *testing.T) {
	contracttest.RateLimits(t, func(*testing.T) identity.RateLimitStore { return identity.NewMemoryRateLimitStore() })
	contracttest.Lockouts(t, func(t *testing.T, clock func() time.Time) identity.LockoutStore {
		s, err := identity.NewMemoryLockoutStore(identity.MemoryLockoutOptions{Clock: clock})
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}
func TestAccountLockout(t *testing.T) {
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	store, err := identity.NewMemoryLockoutStore(identity.MemoryLockoutOptions{Clock: clock, MaxEntries: 2, TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	l := identity.DefaultAccountLockout{Store: store, Clock: clock, MaxAttempts: 3, Duration: time.Hour}
	var checks atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 24 {
		wg.Go(func() {
			<-start
			ok, err := l.CheckPassword(t.Context(), "user", func(context.Context) (bool, error) { checks.Add(1); return false, nil })
			if ok || err != nil {
				t.Error("unexpected login", err)
			}
		})
	}
	close(start)
	wg.Wait()
	state, err := l.Status(t.Context(), "user")
	if err != nil || !state.Locked || state.Failures != 3 || checks.Load() != 3 {
		t.Fatal("wrong guesses admitted", state, checks.Load(), err)
	}
	for _, key := range []string{"a", "b", "c"} {
		if _, err := l.ReserveAttempt(t.Context(), key); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(time.Minute)
	state, err = l.Status(t.Context(), "user")
	if err != nil || !state.Locked {
		t.Fatal("live lock evicted or expired early", err)
	}
	now = now.Add(59 * time.Minute)
	ok, err := l.CheckPassword(t.Context(), "user", func(context.Context) (bool, error) { return true, nil })
	if !ok || err != nil {
		t.Fatal("locked after boundary", err)
	}
	state, err = l.Status(t.Context(), "user")
	if err != nil || state.Locked || state.Failures != 0 {
		t.Fatal("success did not clear failures", state, err)
	}
}
func TestRateLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	s := identity.NewMemoryRateLimitStore()
	l := identity.DefaultRateLimiter{Clock: func() time.Time { return now }, Store: s, Limit: 2, Window: time.Minute}
	ctx := t.Context()
	for i := range 2 {
		r, err := l.Check(ctx, "key")
		if err != nil || !r.Allowed || r.Remaining != 1-i || r.RetryAfter != 0 {
			t.Fatal(r, err)
		}
	}
	now = now.Add(time.Second)
	var denied *identity.AccountError
	if err := l.Require(ctx, "key"); !errors.As(err, &denied) || denied.RetryAfter != 59*time.Second {
		t.Fatal("wrong rate limit", err)
	}
	now = now.Add(59 * time.Second)
	if err := l.Require(ctx, "key"); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := l.Require(cancelled, "key"); !errors.Is(err, context.Canceled) || !errors.As(err, &denied) {
		t.Fatal("storage failure admitted", err)
	}
}

func TestRateLimitedPasswordRoute(t *testing.T) {
	const origin = "https://id.example"
	l := identity.DefaultRateLimiter{Clock: func() time.Time { return time.Unix(1000, 0) }, Window: 2 * time.Second, Limit: 1, Store: identity.NewMemoryRateLimitStore()}
	accounts := &passwordAccounts{}
	h, err := identity.NewHandler(accounts, identity.HandlerOptions{Origin: origin, RateLimit: func(ctx context.Context, r *http.Request) error { return l.Require(ctx, r.URL.Path) }})
	if err != nil {
		t.Fatal(err)
	}
	request := func(email string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/password/reset-request", strings.NewReader("email="+email))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := request("first"); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := request("second"); w.Code != 429 || w.Header().Get("Retry-After") != "2" || accounts.resetRequested != "first" {
		t.Fatal(w.Code, w.Header(), accounts.resetRequested)
	}
}

func TestPasswordRoutesAnswerOnlyAnOutermostAccountError(t *testing.T) {
	limited := &identity.AccountError{Code: "rate_limited", RetryAfter: time.Second}
	for _, tc := range []struct {
		err    error
		status int
	}{{limited, 429}, {fmt.Errorf("limiter: %w", limited), 500}, {errors.New("store down"), 500}} {
		h, err := identity.NewHandler(&passwordAccounts{}, identity.HandlerOptions{Origin: "https://id.example", RateLimit: func(context.Context, *http.Request) error { return tc.err }})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "/password/reset-request", strings.NewReader("email=a"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status || tc.status == 500 && strings.Contains(w.Body.String(), "rate_limited") {
			t.Fatal(tc.err, w.Code, w.Body.String())
		}
	}
}

func TestMemoryLockoutStoreEvictsTheOldestOfEqualLocks(t *testing.T) {
	now := time.UnixMilli(1_000_000_000_000)
	until := now.Add(time.Hour)
	for range 50 {
		store, err := identity.NewMemoryLockoutStore(identity.MemoryLockoutOptions{Clock: func() time.Time { return now }, MaxEntries: 3})
		if err != nil {
			t.Fatal(err)
		}
		for _, user := range []string{"u1", "u2", "u3", "newcomer"} {
			if _, err := store.Increment(t.Context(), user, now); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Lock(t.Context(), user, 1, until, now); err != nil {
				t.Fatal(err)
			}
		}
		if _, ok, _ := store.Get(t.Context(), "u1", now); ok {
			t.Fatal("the oldest of equal locks survived")
		}
		for _, user := range []string{"u2", "u3", "newcomer"} {
			if _, ok, _ := store.Get(t.Context(), user, now); !ok {
				t.Fatal(user, "was evicted instead of the oldest")
			}
		}
	}
}
