package identity_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

const lockNow = 1_000_000

func at(ms int64) time.Time { return time.UnixMilli(ms) }

type manualClock struct {
	mu  sync.Mutex
	now time.Time
}

func newManualClock(ms int64) *manualClock { return &manualClock{now: at(ms)} }
func (c *manualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *manualClock) Set(ms int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = at(ms)
}

type lockHarness struct {
	clock *manualClock
	store *identity.MemoryLockoutStore
}

func newLockHarness(t *testing.T, o identity.MemoryLockoutOptions) *lockHarness {
	t.Helper()
	clock := newManualClock(lockNow)
	o.Clock = clock.Now
	store, err := identity.NewMemoryLockoutStore(o)
	if err != nil {
		t.Fatal(err)
	}
	return &lockHarness{clock, store}
}

func (h *lockHarness) lockout(max int, d time.Duration) identity.AccountLockout {
	return h.over(h.store, max, d)
}

func (h *lockHarness) over(store identity.LockoutStore, max int, d time.Duration) identity.AccountLockout {
	return identity.AccountLockout{Store: store, Clock: h.clock.Now, MaxAttempts: max, Duration: d}
}

func reserve(t *testing.T, l identity.AccountLockout, user string) identity.LockoutStatus {
	t.Helper()
	r, err := l.ReserveAttempt(context.Background(), user)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func lockStatus(t *testing.T, l identity.AccountLockout, user string) identity.LockoutStatus {
	t.Helper()
	r, err := l.Status(context.Background(), user)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func want(failures int, locked, just bool, until int64) identity.LockoutStatus {
	r := identity.LockoutStatus{Locked: locked, JustLocked: just}
	r.Failures = failures
	if until != 0 {
		r.LockedUntil = at(until)
	}
	return r
}

func sameStatus(t *testing.T, got, w identity.LockoutStatus) {
	t.Helper()
	if got.Failures != w.Failures || got.Locked != w.Locked || got.JustLocked != w.JustLocked || !got.LockedUntil.Equal(w.LockedUntil) {
		t.Fatalf("got %+v, want %+v", got, w)
	}
}

func TestLockoutLocksAfterConsecutiveFailureThreshold(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	l := h.lockout(3, time.Minute)
	for range 2 {
		if reserve(t, l, "u1").Locked {
			t.Fatal("locked before the threshold")
		}
	}
	sameStatus(t, reserve(t, l, "u1"), want(3, true, true, lockNow+60_000))
	h.clock.Set(lockNow + 1)
	sameStatus(t, lockStatus(t, l, "u1"), want(3, true, false, lockNow+60_000))
}

// beforeLock runs before ahead of the inner store's Lock when the lock is for
// failures attempts (any when zero), so a test can interleave another caller.
type beforeLock struct {
	identity.LockoutStore
	failures int
	before   func()
}

func (s *beforeLock) Lock(ctx context.Context, user string, observed int, until, now time.Time) (time.Time, error) {
	if s.failures == 0 || s.failures == observed {
		s.before()
	}
	return s.LockoutStore.Lock(ctx, user, observed, until, now)
}

func TestLockoutKeepsReportedLockEndWhenLaterOverBudgetAttemptLocksToo(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	l := h.lockout(3, time.Minute)
	h.clock.Set(1000)
	for range 3 {
		reserve(t, l, "u1")
	}
	h.clock.Set(1001)
	sameStatus(t, reserve(t, l, "u1"), want(4, true, false, 61_000))
	sameStatus(t, lockStatus(t, l, "u1"), want(4, true, false, 61_000))
}

func TestLockoutReportsNoNewLockWhenResetLandsBeforeThresholdLock(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	store := &beforeLock{LockoutStore: h.store, before: func() { _ = h.store.Clear(context.Background(), "u1") }}
	l := h.over(store, 3, time.Minute)
	for range 2 {
		if _, err := h.store.Increment(context.Background(), "u1", at(lockNow)); err != nil {
			t.Fatal(err)
		}
	}
	if reserve(t, l, "u1").JustLocked {
		t.Fatal("the lockout event fires only for a lock that exists")
	}
	h.clock.Set(lockNow + 1)
	if lockStatus(t, l, "u1").Locked {
		t.Fatal("locked after reset")
	}
}

func TestLockoutTwoInstancesSharingAStoreAgree(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	first, second := h.lockout(3, time.Minute), h.lockout(3, time.Minute)
	reserve(t, first, "u1")
	reserve(t, second, "u1")
	if !reserve(t, first, "u1").JustLocked {
		t.Fatal("third attempt did not lock")
	}
	h.clock.Set(lockNow + 1)
	sameStatus(t, lockStatus(t, second, "u1"), want(3, true, false, lockNow+60_000))
	if err := second.Reset(context.Background(), "u1"); err != nil {
		t.Fatal(err)
	}
	sameStatus(t, lockStatus(t, first, "u1"), want(0, false, false, 0))
}

func TestLockoutReleaseTakesBackOneReservedAttempt(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	l := h.lockout(3, time.Minute)
	reserve(t, l, "u1")
	reserve(t, l, "u1")
	if err := l.ReleaseAttempt(context.Background(), "u1"); err != nil {
		t.Fatal(err)
	}
	sameStatus(t, lockStatus(t, l, "u1"), want(1, false, false, 0))
}

func lockStore(t *testing.T, ttl time.Duration, max int) *identity.MemoryLockoutStore {
	t.Helper()
	return newLockHarness(t, identity.MemoryLockoutOptions{TTL: ttl, MaxEntries: max}).store
}

func increment(t *testing.T, s identity.LockoutStore, user string, ms int64) identity.LockoutRecord {
	t.Helper()
	r, err := s.Increment(context.Background(), user, at(ms))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func failuresAt(t *testing.T, s identity.LockoutStore, user string, ms int64) int {
	t.Helper()
	r, ok, err := s.Get(context.Background(), user, at(ms))
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		return -1
	}
	return r.Failures
}

const hourMs = 3_600_000

func TestMemoryLockoutStoreRefusesNegativeLimits(t *testing.T) {
	for _, o := range []identity.MemoryLockoutOptions{
		{Clock: time.Now, TTL: -1},
		{Clock: time.Now, MaxEntries: -1},
		{},
	} {
		if _, err := identity.NewMemoryLockoutStore(o); err == nil {
			t.Fatalf("accepted %+v", o)
		}
	}
}

func TestMemoryLockoutStoreSweepsExpiredRecordsAsFailuresAccumulate(t *testing.T) {
	s := lockStore(t, time.Hour, 10_000)
	for i := range 50 {
		increment(t, s, fmt.Sprintf("idle:%d", i), lockNow)
	}
	if s.Len() != 50 {
		t.Fatal(s.Len())
	}
	for range 1_000 {
		increment(t, s, "active", lockNow+2*hourMs)
	}
	if s.Len() != 1 {
		t.Fatal(s.Len())
	}
}

func TestMemoryLockoutStoreReclaimsExpiredRecordsBeforeEvictingLiveOnes(t *testing.T) {
	s := lockStore(t, time.Hour, 3)
	for range 3 {
		increment(t, s, "expired", lockNow)
	}
	increment(t, s, "live-a", lockNow+hourMs-1)
	increment(t, s, "live-b", lockNow+hourMs-1)
	increment(t, s, "new", lockNow+hourMs)
	if failuresAt(t, s, "expired", lockNow+hourMs) != -1 || failuresAt(t, s, "live-a", lockNow+hourMs) != 1 || failuresAt(t, s, "live-b", lockNow+hourMs) != 1 {
		t.Fatal("evicted a live record while an expired one remained")
	}
}

func TestMemoryLockoutStoreEvictsFewestFailuresFirst(t *testing.T) {
	s := lockStore(t, 24*time.Hour, 2)
	increment(t, s, "warm", lockNow)
	increment(t, s, "warm", lockNow)
	increment(t, s, "cold", lockNow+1)
	increment(t, s, "new", lockNow+2)
	if failuresAt(t, s, "warm", lockNow+2) != 2 || failuresAt(t, s, "cold", lockNow+2) != -1 {
		t.Fatal("wrong record evicted")
	}
}

func TestMemoryLockoutStoreEvictsUnlockedRecordBeforeLockedOne(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{TTL: 24 * time.Hour, MaxEntries: 2})
	l := h.lockout(2, time.Hour)
	reserve(t, l, "locked")
	reserve(t, l, "locked")
	for range 5 {
		increment(t, h.store, "busy", lockNow)
	}
	increment(t, h.store, "new", lockNow+1)
	h.clock.Set(lockNow + 1)
	if !lockStatus(t, l, "locked").Locked || failuresAt(t, h.store, "busy", lockNow+1) != -1 {
		t.Fatal("a lock was evicted before an unlocked record")
	}
}

func TestMemoryLockoutStoreEvictsLongestIdleAmongEqualFailures(t *testing.T) {
	s := lockStore(t, 24*time.Hour, 2)
	increment(t, s, "idle", lockNow)
	increment(t, s, "recent", lockNow+10)
	increment(t, s, "new", lockNow+20)
	if failuresAt(t, s, "idle", lockNow+20) != -1 || failuresAt(t, s, "recent", lockNow+20) != 1 {
		t.Fatal("wrong record evicted")
	}
}

func TestMemoryLockoutStoreSetTimesNewRecordFromItsClock(t *testing.T) {
	s := lockStore(t, time.Hour, 10)
	if err := s.Set(context.Background(), "u1", identity.LockoutRecord{Failures: 4}); err != nil {
		t.Fatal(err)
	}
	if failuresAt(t, s, "u1", lockNow+hourMs-1) != 4 || failuresAt(t, s, "u1", lockNow+hourMs) != -1 {
		t.Fatal("set record not timed from the store clock")
	}
	if err := s.Set(context.Background(), "u1", identity.LockoutRecord{Failures: -1}); err == nil {
		t.Fatal("negative count accepted")
	}
}

func TestLockoutRefusesInvalidConfiguration(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	for _, l := range []identity.AccountLockout{
		{Clock: h.clock.Now},
		{Store: h.store},
		{Store: h.store, Clock: h.clock.Now, MaxAttempts: -1},
		{Store: h.store, Clock: h.clock.Now, Duration: -1},
	} {
		if _, err := l.ReserveAttempt(context.Background(), "u1"); err == nil {
			t.Fatalf("accepted %+v", l)
		}
		if _, err := l.Status(context.Background(), "u1"); err == nil {
			t.Fatal("status accepted bad config")
		}
		if l.ReleaseAttempt(context.Background(), "u1") == nil || l.Reset(context.Background(), "u1") == nil {
			t.Fatal("release or reset accepted bad config")
		}
	}
}
