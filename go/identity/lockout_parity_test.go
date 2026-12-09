package identity_test

import (
	"context"
	"fmt"
	"math"
	"sort"
	"sync"
	"sync/atomic"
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

func TestLockoutExpiredLockReadsUnlockedAndNewFailureStartsFresh(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	l := h.lockout(2, time.Second)
	reserve(t, l, "u1")
	reserve(t, l, "u1")
	h.clock.Set(lockNow + 500)
	if !lockStatus(t, l, "u1").Locked {
		t.Fatal("lock ended early")
	}
	h.clock.Set(lockNow + 1_001)
	if lockStatus(t, l, "u1").Locked {
		t.Fatal("lock outlived its duration")
	}
	h.clock.Set(lockNow + 2_000)
	sameStatus(t, reserve(t, l, "u1"), want(1, false, false, 0))
}

func TestLockoutFailuresDuringActiveLockKeepItWithoutRetriggering(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	l := h.lockout(2, time.Minute)
	reserve(t, l, "u1")
	reserve(t, l, "u1")
	h.clock.Set(lockNow + 10)
	sameStatus(t, reserve(t, l, "u1"), want(3, true, false, lockNow+60_000))
}

func TestLockoutResetClearsFailuresAndLock(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	l := h.lockout(2, time.Minute)
	reserve(t, l, "u1")
	reserve(t, l, "u1")
	if err := l.Reset(context.Background(), "u1"); err != nil {
		t.Fatal(err)
	}
	sameStatus(t, lockStatus(t, l, "u1"), want(0, false, false, 0))
}

func TestLockoutTracksAccountsIndependently(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	l := h.lockout(2, time.Minute)
	reserve(t, l, "u1")
	reserve(t, l, "u1")
	if !lockStatus(t, l, "u1").Locked || lockStatus(t, l, "u2").Locked {
		t.Fatal("accounts share a lock")
	}
}

func concurrentReservations(t *testing.T, l identity.AccountLockout, n int) []identity.LockoutStatus {
	t.Helper()
	results := make([]identity.LockoutStatus, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Go(func() {
			<-start
			r, err := l.ReserveAttempt(context.Background(), "u1")
			if err != nil {
				t.Error(err)
			}
			results[i] = r
		})
	}
	close(start)
	wg.Wait()
	return results
}

func TestLockoutConcurrentFailuresNeitherLoseCountsNorDoubleReportJustLocked(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	l := h.lockout(5, time.Minute)
	results := concurrentReservations(t, l, 8)
	var failures []int
	just := 0
	for _, r := range results {
		failures = append(failures, r.Failures)
		if r.JustLocked {
			just++
		}
	}
	sort.Ints(failures)
	if fmt.Sprint(failures) != "[1 2 3 4 5 6 7 8]" || just != 1 {
		t.Fatal(failures, just)
	}
	h.clock.Set(lockNow + 1)
	if !lockStatus(t, l, "u1").Locked {
		t.Fatal("not locked")
	}
}

func TestLockoutAdmitsExactlyMaxAttemptsOfConcurrentReservations(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	l := h.lockout(3, time.Minute)
	var admitted []int
	just := 0
	for _, r := range concurrentReservations(t, l, 10) {
		if !r.Locked || r.JustLocked {
			admitted = append(admitted, r.Failures)
		}
		if r.JustLocked {
			just++
		}
	}
	sort.Ints(admitted)
	if fmt.Sprint(admitted) != "[1 2 3]" || just != 1 {
		t.Fatal(admitted, just)
	}
}

func TestLockoutRefusesReservationAgainstActiveLockWithoutMovingIt(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	l := h.lockout(2, time.Minute)
	reserve(t, l, "u1")
	reserve(t, l, "u1")
	h.clock.Set(lockNow + 5_000)
	sameStatus(t, reserve(t, l, "u1"), want(3, true, false, lockNow+60_000))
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

func TestLockoutReportsStoredLockEndWhenOverBudgetLockLandsBeforeThresholdLock(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	overClock := newManualClock(1001)
	over := identity.AccountLockout{Store: h.store, Clock: overClock.Now, MaxAttempts: 3, Duration: time.Minute}
	var overResult identity.LockoutStatus
	store := &beforeLock{LockoutStore: h.store, failures: 3, before: func() { overResult = reserve(t, over, "u1") }}
	l := h.over(store, 3, time.Minute)
	h.clock.Set(1000)
	reserve(t, l, "u1")
	reserve(t, l, "u1")
	threshold := reserve(t, l, "u1")
	sameStatus(t, overResult, want(4, true, false, 61_001))
	sameStatus(t, threshold, want(3, true, true, 61_001))
	h.clock.Set(1001)
	if got := lockStatus(t, l, "u1").LockedUntil; !got.Equal(at(61_001)) {
		t.Fatal(got)
	}
}

func TestLockoutStartsNewLockReportedOnceAfterReleasedAttemptUndidLastOne(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	l := h.lockout(2, time.Minute)
	h.clock.Set(1000)
	reserve(t, l, "u1")
	first := reserve(t, l, "u1")
	if err := l.ReleaseAttempt(context.Background(), "u1"); err != nil {
		t.Fatal(err)
	}
	sameStatus(t, lockStatus(t, l, "u1"), want(1, false, false, 0))
	h.clock.Set(5000)
	second := reserve(t, l, "u1")
	if !first.LockedUntil.Equal(at(61_000)) {
		t.Fatal(first)
	}
	sameStatus(t, second, want(2, true, true, 65_000))
}

func TestLockoutDoesNotRelockAccountResetWhileOverBudgetAttemptWasLocking(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	store := &beforeLock{LockoutStore: h.store, before: func() { _ = h.store.Clear(context.Background(), "u1") }}
	l := h.over(store, 3, time.Minute)
	for range 3 {
		if _, err := h.store.Increment(context.Background(), "u1", at(lockNow)); err != nil {
			t.Fatal(err)
		}
	}
	sameStatus(t, reserve(t, l, "u1"), want(1, false, false, 0))
	h.clock.Set(lockNow + 1)
	sameStatus(t, lockStatus(t, l, "u1"), want(1, false, false, 0))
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

type refusingLockStore struct {
	identity.LockoutStore
	increments atomic.Int32
}

func (s *refusingLockStore) Increment(ctx context.Context, user string, now time.Time) (identity.LockoutRecord, error) {
	s.increments.Add(1)
	return s.LockoutStore.Increment(ctx, user, now)
}

func (s *refusingLockStore) Lock(context.Context, string, int, time.Time, time.Time) (time.Time, error) {
	return time.Time{}, nil
}

func TestLockoutAdmitsAttemptUnlockedWhenRecountsLockIsRefusedToo(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	store := &refusingLockStore{LockoutStore: h.store}
	l := h.over(store, 2, time.Minute)
	increment(t, h.store, "u1", lockNow)
	attempt := reserve(t, l, "u1")
	if n := store.increments.Load(); n != 2 {
		t.Fatalf("a refused lock is retried against one fresh count, never looped: %d", n)
	}
	sameStatus(t, attempt, want(3, false, false, 0))
	if lockStatus(t, l, "u1").Locked {
		t.Fatal("locked")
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

func TestLockoutReleaseDropsLockReleasedAttemptsCountCreated(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	l := h.lockout(3, time.Minute)
	for range 3 {
		reserve(t, l, "u1")
	}
	if !lockStatus(t, l, "u1").Locked {
		t.Fatal("not locked")
	}
	if err := l.ReleaseAttempt(context.Background(), "u1"); err != nil {
		t.Fatal(err)
	}
	sameStatus(t, lockStatus(t, l, "u1"), want(2, false, false, 0))
	if !reserve(t, l, "u1").JustLocked {
		t.Fatal("the next counted attempt reaches the threshold again and announces it")
	}
}

func TestLockoutReleaseKeepsLockRemainingAttemptsStillReach(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	l := h.lockout(3, time.Minute)
	for range 4 {
		reserve(t, l, "u1")
	}
	if err := l.ReleaseAttempt(context.Background(), "u1"); err != nil {
		t.Fatal(err)
	}
	sameStatus(t, lockStatus(t, l, "u1"), want(3, true, false, lockNow+60_000))
}

func TestLockoutReleaseLeavesAccountWithNoRecordUntouched(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	l := h.lockout(3, time.Minute)
	if err := l.ReleaseAttempt(context.Background(), "u1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := h.store.Get(context.Background(), "u1", at(lockNow)); ok {
		t.Fatal("release created a record")
	}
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

func TestMemoryLockoutStoreDropsRecordIdlePastItsTTL(t *testing.T) {
	s := lockStore(t, time.Hour, 10_000)
	increment(t, s, "u1", lockNow)
	increment(t, s, "u1", lockNow+10)
	if failuresAt(t, s, "u1", lockNow+hourMs+9) != 2 || failuresAt(t, s, "u1", lockNow+hourMs+10) != -1 || s.Len() != 0 {
		t.Fatal("ttl not measured from the last write")
	}
}

func TestMemoryLockoutStoreStartsFreshCountAfterTTL(t *testing.T) {
	s := lockStore(t, time.Hour, 10_000)
	increment(t, s, "u1", lockNow)
	increment(t, s, "u1", lockNow)
	if r := increment(t, s, "u1", lockNow+hourMs); r.Failures != 1 || !r.LockedUntil.IsZero() {
		t.Fatal(r)
	}
}

func TestMemoryLockoutStoreKeepsRecordPastTTLWhileLocked(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{TTL: time.Hour, MaxEntries: 10_000})
	l := h.lockout(2, 3*time.Hour)
	reserve(t, l, "u1")
	reserve(t, l, "u1")
	h.clock.Set(lockNow + 2*hourMs)
	if !lockStatus(t, l, "u1").Locked || !reserve(t, l, "u1").Locked {
		t.Fatal("lock dropped with the idle record")
	}
	if failuresAt(t, h.store, "u1", lockNow+4*hourMs) != -1 {
		t.Fatal("record kept after lock and ttl")
	}
}

func TestMemoryLockoutStoreDefaultsTo24HourTTL(t *testing.T) {
	s := lockStore(t, 0, 0)
	increment(t, s, "u1", lockNow)
	if failuresAt(t, s, "u1", lockNow+24*hourMs-1) != 1 || failuresAt(t, s, "u1", lockNow+24*hourMs) != -1 {
		t.Fatal("default ttl is not 24 hours")
	}
}

func TestMemoryLockoutStoreKeepsRecordsForeverWithTheLongestTTL(t *testing.T) {
	s := lockStore(t, time.Duration(math.MaxInt64), 0)
	increment(t, s, "u1", lockNow)
	if failuresAt(t, s, "u1", lockNow+100*365*24*hourMs) != 1 {
		t.Fatal("record expired")
	}
}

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

func TestMemoryLockoutStoreHoldsAtMostMaxEntries(t *testing.T) {
	s := lockStore(t, 24*time.Hour, 100)
	for i := range 1_000 {
		increment(t, s, fmt.Sprintf("u%d", i), lockNow+int64(i))
	}
	if s.Len() != 100 || failuresAt(t, s, "u999", lockNow+1_000) != 1 {
		t.Fatal(s.Len())
	}
}

func TestMemoryLockoutStoreDefaultsTo10000RecordCap(t *testing.T) {
	s := lockStore(t, 0, 0)
	for i := range 10_050 {
		increment(t, s, fmt.Sprintf("u%d", i), lockNow)
	}
	if s.Len() != 10_000 {
		t.Fatal(s.Len())
	}
}

func TestMemoryLockoutStoreWithLargestCapNeverEvictsByCount(t *testing.T) {
	s := lockStore(t, 0, math.MaxInt)
	for i := range 10_050 {
		increment(t, s, fmt.Sprintf("u%d", i), lockNow)
	}
	if s.Len() != 10_050 {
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

func TestMemoryLockoutStoreEvictsLockEndingSoonestOnceOnlyLocksRemain(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{TTL: 24 * time.Hour, MaxEntries: 2})
	l := h.lockout(1, time.Hour)
	reserve(t, l, "ends-first")
	h.clock.Set(lockNow + 10)
	reserve(t, l, "ends-last")
	increment(t, h.store, "new", lockNow+20)
	h.clock.Set(lockNow + 20)
	if lockStatus(t, l, "ends-first").Locked {
		t.Fatal("kept the lock ending first")
	}
	sameStatus(t, lockStatus(t, l, "ends-last"), want(1, true, false, lockNow+10+hourMs))
}

func TestMemoryLockoutStoreKeepsLockThroughFloodAgainstOtherAccounts(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{TTL: 24 * time.Hour, MaxEntries: 100})
	l := h.lockout(3, time.Hour)
	for range 3 {
		reserve(t, l, "victim")
	}
	h.clock.Set(lockNow + 1)
	for i := range 5_000 {
		reserve(t, l, fmt.Sprintf("other-%d", i))
	}
	h.clock.Set(lockNow + 2)
	if !lockStatus(t, l, "victim").Locked || h.store.Len() != 100 {
		t.Fatal("flood evicted the lock", h.store.Len())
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

func TestLockoutAPermanentLockDoesNotOverflowTheClock(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	l := h.lockout(1, time.Duration(math.MaxInt64))
	if !reserve(t, l, "u1").JustLocked {
		t.Fatal("not locked")
	}
	h.clock.Set(lockNow + 10*365*24*hourMs)
	if !lockStatus(t, l, "u1").Locked {
		t.Fatal("permanent lock ended")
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

func TestLockoutDefaultsToTenAttemptsAndFifteenMinutes(t *testing.T) {
	h := newLockHarness(t, identity.MemoryLockoutOptions{})
	l := identity.AccountLockout{Store: h.store, Clock: h.clock.Now}
	for range 9 {
		if reserve(t, l, "u1").Locked {
			t.Fatal("locked before ten")
		}
	}
	sameStatus(t, reserve(t, l, "u1"), want(10, true, true, lockNow+15*60_000))
}
