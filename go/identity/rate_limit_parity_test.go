package identity_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/oauthtest"
)

func rateLimiter(limit int, store identity.RateLimitStore, clock *oauthtest.ManualClock) identity.DefaultRateLimiter {
	return identity.DefaultRateLimiter{Store: store, Clock: clock.Now, Limit: limit, Window: time.Second}
}

func check(t *testing.T, l identity.DefaultRateLimiter, key string) identity.RateLimitResult {
	t.Helper()
	r, err := l.Check(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRateLimitersSharingAStoreAgreeOnTheLimit(t *testing.T) {
	clock := oauthtest.NewManualClock(at(lockNow))
	store := identity.NewMemoryRateLimitStore()
	first, second := rateLimiter(3, store, clock), rateLimiter(3, store, clock)
	if check(t, first, "signin:a").Remaining != 2 || check(t, second, "signin:a").Remaining != 1 || !check(t, first, "signin:a").Allowed {
		t.Fatal("limiters disagree")
	}
	clock.Set(at(lockNow + 400))
	r := check(t, second, "signin:a")
	if r.Allowed || r.Remaining != 0 || !r.ResetAt.Equal(at(lockNow+1000)) || r.RetryAfter != 600*time.Millisecond {
		t.Fatal(r)
	}
	if err := first.Reset(context.Background(), "signin:a"); err != nil {
		t.Fatal(err)
	}
	if !check(t, second, "signin:a").Allowed {
		t.Fatal("reset not shared")
	}
}

type badRateStore struct{ bucket identity.RateBucket }

func (s badRateStore) Increment(context.Context, string, time.Duration, time.Time) (identity.RateBucket, error) {
	return s.bucket, nil
}
func (badRateStore) Reset(context.Context, string) error { return nil }

func TestRateLimiterRefusesInvalidConfigurationAndBuckets(t *testing.T) {
	clock := oauthtest.NewManualClock(at(lockNow))
	store := identity.NewMemoryRateLimitStore()
	for _, l := range []identity.DefaultRateLimiter{
		{Clock: clock.Now},
		{Store: store},
		{Store: store, Clock: clock.Now, Limit: -1},
		{Store: store, Clock: clock.Now, Window: -1},
		{Store: badRateStore{identity.RateBucket{Count: 0, ResetAt: at(lockNow + 1)}}, Clock: clock.Now},
		{Store: badRateStore{identity.RateBucket{Count: 1, ResetAt: at(lockNow)}}, Clock: clock.Now},
	} {
		if _, err := l.Check(context.Background(), "k"); err == nil {
			t.Fatalf("accepted %+v", l)
		}
	}
	if err := (identity.DefaultRateLimiter{}).Reset(context.Background(), "k"); err == nil {
		t.Fatal("reset without a store")
	}
	if _, err := store.Increment(context.Background(), "k", 0, at(lockNow)); err == nil {
		t.Fatal("zero window accepted")
	}
}

func rateIncrement(t *testing.T, s *identity.MemoryRateLimitStore, key string, window time.Duration, now time.Time) identity.RateBucket {
	t.Helper()
	b, err := s.Increment(context.Background(), key, window, now)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var rateT0 = at(1_000_000)

func TestMemoryRateLimitStoreSweepsLapsedBucketsAsWritesAccumulate(t *testing.T) {
	s := identity.NewMemoryRateLimitStore()
	for i := range 50 {
		rateIncrement(t, s, fmt.Sprintf("lapsing:%d", i), time.Second, rateT0)
	}
	if s.Len() != 50 {
		t.Fatal(s.Len())
	}
	for range 1_000 {
		rateIncrement(t, s, "still-live", time.Minute, rateT0.Add(2*time.Second))
	}
	if s.Len() != 1 {
		t.Fatal(s.Len())
	}
}

func TestMemoryRateLimitStoreReclaimsLapsedBucketsAtCapacityBeforeTouchingLiveOnes(t *testing.T) {
	s := identity.NewMemoryRateLimitStore()
	for i := range 10_000 {
		rateIncrement(t, s, fmt.Sprintf("lapsing:%d", i), time.Second, rateT0)
	}
	if s.Len() != 10_000 {
		t.Fatal(s.Len())
	}
	later := rateT0.Add(5 * time.Second)
	for i := range 5_000 {
		rateIncrement(t, s, fmt.Sprintf("live:%d", i), time.Minute, later)
	}
	if s.Len() != 5_000 || rateIncrement(t, s, "live:0", time.Minute, later).Count != 2 {
		t.Fatal(s.Len())
	}
}

func TestMemoryRateLimitStoreEvictsTheColdestBucketFirstWhenEveryBucketIsLive(t *testing.T) {
	s := identity.NewMemoryRateLimitStore()
	rateIncrement(t, s, "warm", time.Hour, rateT0)
	rateIncrement(t, s, "warm", time.Hour, rateT0)
	for i := range 10_000 {
		rateIncrement(t, s, fmt.Sprintf("cold:%d", i), time.Hour, rateT0.Add(time.Duration(i)))
	}
	if c := rateIncrement(t, s, "warm", time.Hour, rateT0).Count; c != 3 {
		t.Fatal("warm evicted", c)
	}
	if c := rateIncrement(t, s, "cold:9999", time.Hour, rateT0).Count; c != 2 {
		t.Fatal("newest cold key evicted", c)
	}
}

func TestMemoryRateLimitStoreHonoursCancellation(t *testing.T) {
	s := identity.NewMemoryRateLimitStore()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Increment(ctx, "k", time.Minute, rateT0); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := s.Reset(ctx, "k"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

type failingRateStore struct{ err error }

func (s failingRateStore) Increment(context.Context, string, time.Duration, time.Time) (identity.RateBucket, error) {
	return identity.RateBucket{}, s.err
}
func (failingRateStore) Reset(context.Context, string) error { return nil }

func TestServiceRefusesAsRateLimitedWhenTheCheckFailsUnderEnforcement(t *testing.T) {
	down := errors.New("limiter backend down")
	var events []identity.IdentityEvent
	zero := time.Duration(0)
	clock := oauthtest.NewManualClock(at(lockNow))
	s, err := identity.NewService(identity.ServiceOptions[memProfile, memUser]{
		Users: newMemUsers(), Clock: clock.Now, Passwords: identity.PBKDF2PasswordHasher{Iterations: 10},
		SignInLimiter:     &identity.DefaultRateLimiter{Store: failingRateStore{down}, Clock: clock.Now, Limit: 1, Window: time.Minute},
		FailedSignInFloor: &zero,
		OnEvent:           func(_ context.Context, e identity.IdentityEvent) { events = append(events, e) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SignUp(t.Context(), "correct horse", memProfile{Login: "a@b.co"}); err != nil {
		t.Fatal(err)
	}
	_, err = s.SignIn(t.Context(), "a@b.co", "correct horse")
	var limited *identity.AccountError
	if !errors.As(err, &limited) || limited.Code != "rate_limited" || !errors.Is(err, down) {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Kind == "sign_in.rate_limited" {
			t.Fatal("a failed check is not a rate-limit decision", events)
		}
	}
}
