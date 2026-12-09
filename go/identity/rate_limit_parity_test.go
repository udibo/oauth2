package identity_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

func rateLimiter(limit int, store identity.RateLimitStore, clock *manualClock) identity.RateLimiter {
	return identity.RateLimiter{Store: store, Clock: clock.Now, Limit: limit, Window: time.Second}
}

func check(t *testing.T, l identity.RateLimiter, key string) identity.RateLimitResult {
	t.Helper()
	r, err := l.Check(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRateLimiterAllowsUpToTheLimitThenBlocksWithinTheWindow(t *testing.T) {
	clock := newManualClock(lockNow)
	l := rateLimiter(3, identity.NewMemoryRateLimitStore(), clock)
	for i := 1; i <= 3; i++ {
		if r := check(t, l, "k"); !r.Allowed || r.Remaining != 3-i {
			t.Fatal(i, r)
		}
	}
	if r := check(t, l, "k"); r.Allowed || r.Remaining != 0 || r.RetryAfter != time.Second {
		t.Fatal(r)
	}
}

func TestRateLimiterStartsAFreshWindowAfterItElapses(t *testing.T) {
	clock := newManualClock(lockNow)
	l := rateLimiter(1, identity.NewMemoryRateLimitStore(), clock)
	if !check(t, l, "k").Allowed || check(t, l, "k").Allowed {
		t.Fatal("first window")
	}
	clock.Set(lockNow + 1001)
	if !check(t, l, "k").Allowed {
		t.Fatal("window did not reset")
	}
}

func TestRateLimiterTracksKeysIndependentlyAndResetClearsOne(t *testing.T) {
	clock := newManualClock(lockNow)
	l := rateLimiter(1, identity.NewMemoryRateLimitStore(), clock)
	if !check(t, l, "a").Allowed || !check(t, l, "b").Allowed || check(t, l, "a").Allowed {
		t.Fatal("keys share a window")
	}
	if err := l.Reset(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	if !check(t, l, "a").Allowed {
		t.Fatal("reset kept the window")
	}
}

func TestRateLimitersSharingAStoreAgreeOnTheLimit(t *testing.T) {
	clock := newManualClock(lockNow)
	store := identity.NewMemoryRateLimitStore()
	first, second := rateLimiter(3, store, clock), rateLimiter(3, store, clock)
	if check(t, first, "signin:a").Remaining != 2 || check(t, second, "signin:a").Remaining != 1 || !check(t, first, "signin:a").Allowed {
		t.Fatal("limiters disagree")
	}
	clock.Set(lockNow + 400)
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

func TestRateLimiterDefaultsToTenPerFifteenMinutes(t *testing.T) {
	clock := newManualClock(lockNow)
	l := identity.RateLimiter{Store: identity.NewMemoryRateLimitStore(), Clock: clock.Now}
	for range 10 {
		check(t, l, "k")
	}
	if r := check(t, l, "k"); r.Allowed || r.RetryAfter != 15*time.Minute {
		t.Fatal(r)
	}
}

type badRateStore struct{ bucket identity.RateBucket }

func (s badRateStore) Increment(context.Context, string, time.Duration, time.Time) (identity.RateBucket, error) {
	return s.bucket, nil
}
func (badRateStore) Reset(context.Context, string) error { return nil }

func TestRateLimiterRefusesInvalidConfigurationAndBuckets(t *testing.T) {
	clock := newManualClock(lockNow)
	store := identity.NewMemoryRateLimitStore()
	for _, l := range []identity.RateLimiter{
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
	if err := (identity.RateLimiter{}).Reset(context.Background(), "k"); err == nil {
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

func TestMemoryRateLimitStoreKeepsTheBucketMapBoundedWhenUniqueKeysFloodIn(t *testing.T) {
	s := identity.NewMemoryRateLimitStore()
	for i := range 12_000 {
		rateIncrement(t, s, fmt.Sprintf("signin:attacker-%d", i), time.Minute, rateT0)
	}
	if s.Len() > 10_000 || s.Len() == 0 {
		t.Fatal(s.Len())
	}
}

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

func TestMemoryRateLimitStoreKeepsABlockingCounterThroughAUniqueKeyFlood(t *testing.T) {
	s := identity.NewMemoryRateLimitStore()
	window := 15 * time.Minute
	for range 10 {
		rateIncrement(t, s, "signin:victim@example.com", window, rateT0)
	}
	for i := range 40_000 {
		rateIncrement(t, s, fmt.Sprintf("pwreset:junk-%d@x.com", i), window, rateT0)
	}
	if c := rateIncrement(t, s, "signin:victim@example.com", window, rateT0).Count; c != 11 || s.Len() > 10_000 {
		t.Fatal(c, s.Len())
	}
}

func TestMemoryRateLimitStoreDoesNotLoseCountsUnderConcurrentIncrements(t *testing.T) {
	s := identity.NewMemoryRateLimitStore()
	counts := make([]int, 100)
	var wg sync.WaitGroup
	for i := range counts {
		wg.Go(func() { counts[i] = rateIncrement(t, s, "k", time.Minute, rateT0).Count })
	}
	wg.Wait()
	sort.Ints(counts)
	for i, c := range counts {
		if c != i+1 {
			t.Fatal(counts)
		}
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

func TestRateLimiterANeverEndingWindowDoesNotOverflowTheClock(t *testing.T) {
	clock := newManualClock(lockNow)
	l := rateLimiter(1, identity.NewMemoryRateLimitStore(), clock)
	l.Window = time.Duration(math.MaxInt64)
	if !check(t, l, "k").Allowed {
		t.Fatal("first attempt refused")
	}
	clock.Set(lockNow + 10*365*24*hourMs)
	if check(t, l, "k").Allowed {
		t.Fatal("window ended")
	}
}

type failingRateStore struct{ err error }

func (s failingRateStore) Increment(context.Context, string, time.Duration, time.Time) (identity.RateBucket, error) {
	return identity.RateBucket{}, s.err
}
func (failingRateStore) Reset(context.Context, string) error { return nil }

type serviceLimitFixture struct {
	s      *identity.Service[memProfile, memUser]
	events []identity.IdentityEvent
}

func newServiceLimitFixture(t *testing.T, store identity.RateLimitStore, logOnly bool) *serviceLimitFixture {
	t.Helper()
	f := &serviceLimitFixture{}
	zero := time.Duration(0)
	users := newMemUsers()
	clock := newManualClock(lockNow)
	s, err := identity.NewService(identity.ServiceOptions[memProfile, memUser]{
		Users: users, Clock: clock.Now, Passwords: identity.PasswordHasher{Iterations: 10},
		SignInLimiter:     &identity.RateLimiter{Store: store, Clock: clock.Now, Limit: 1, Window: time.Minute},
		LogOnly:           logOnly,
		FailedSignInFloor: &zero,
		OnEvent:           func(_ context.Context, e identity.IdentityEvent) { f.events = append(f.events, e) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SignUp(t.Context(), "correct horse", memProfile{Login: "a@b.co"}); err != nil {
		t.Fatal(err)
	}
	f.s = s
	return f
}

func (f *serviceLimitFixture) kinds() []string {
	var out []string
	for _, e := range f.events {
		out = append(out, e.Kind)
	}
	return out
}

func TestServiceRefusesWithTheLimitersRetryAfterOnceItBlocks(t *testing.T) {
	f := newServiceLimitFixture(t, identity.NewMemoryRateLimitStore(), false)
	if id, err := f.s.SignIn(t.Context(), "a@b.co", "wrong"); err != nil || id != "" {
		t.Fatal(id, err)
	}
	_, err := f.s.SignIn(t.Context(), "a@b.co", "correct horse")
	var limited *identity.AccountError
	if !errors.As(err, &limited) || limited.Code != "rate_limited" || limited.RetryAfter != time.Minute {
		t.Fatal(err)
	}
	last := f.events[len(f.events)-1]
	if last.Kind != "sign_in.rate_limited" || !last.Enforced || last.RetryAfter != time.Minute || last.Identifier != "a@b.co" {
		t.Fatalf("%+v", last)
	}
}

func TestServiceEmitsWithoutRefusingInLogOnlyMode(t *testing.T) {
	f := newServiceLimitFixture(t, identity.NewMemoryRateLimitStore(), true)
	if id, err := f.s.SignIn(t.Context(), "a@b.co", "wrong"); err != nil || id != "" {
		t.Fatal(id, err)
	}
	if id, err := f.s.SignIn(t.Context(), "a@b.co", "correct horse"); err != nil || id == "" {
		t.Fatal(id, err)
	}
	var limited []identity.IdentityEvent
	for _, e := range f.events {
		if e.Kind == "sign_in.rate_limited" {
			limited = append(limited, e)
		}
	}
	if len(limited) != 1 || limited[0].Enforced || limited[0].RetryAfter != time.Minute {
		t.Fatalf("%+v", f.events)
	}
}

func TestServiceRefusesAsRateLimitedWhenTheCheckFailsUnderEnforcement(t *testing.T) {
	down := errors.New("limiter backend down")
	f := newServiceLimitFixture(t, failingRateStore{down}, false)
	_, err := f.s.SignIn(t.Context(), "a@b.co", "correct horse")
	var limited *identity.AccountError
	if !errors.As(err, &limited) || limited.Code != "rate_limited" || !errors.Is(err, down) {
		t.Fatal(err)
	}
	for _, k := range f.kinds() {
		if k == "sign_in.rate_limited" {
			t.Fatal("a failed check is not a rate-limit decision", f.kinds())
		}
	}
}

func TestServiceLetsTheAttemptThroughWhenTheCheckFailsInLogOnlyMode(t *testing.T) {
	f := newServiceLimitFixture(t, failingRateStore{errors.New("limiter backend down")}, true)
	if id, err := f.s.SignIn(t.Context(), "a@b.co", "correct horse"); err != nil || id == "" {
		t.Fatal(id, err)
	}
	for _, k := range f.kinds() {
		if k == "sign_in.rate_limited" {
			t.Fatal(f.kinds())
		}
	}
}

func TestServiceKeepsAnAccountErrorTheLimiterReturns(t *testing.T) {
	for _, logOnly := range []bool{false, true} {
		f := newServiceLimitFixture(t, failingRateStore{&identity.AccountError{Code: "invalid_token"}}, logOnly)
		_, err := f.s.SignIn(t.Context(), "a@b.co", "correct horse")
		var e *identity.AccountError
		if !errors.As(err, &e) || e.Code != "invalid_token" {
			t.Fatal(logOnly, err)
		}
	}
}
