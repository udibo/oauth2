package identity

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"
)

// A zero LockedUntil means no lock. Failures includes reservations whose
// password check has not yet completed.
type LockoutRecord struct {
	Failures    int
	LockedUntil time.Time
}

// LockoutStore counts failed sign-ins per user. Increment, Lock and Release
// must be atomic.
type LockoutStore interface {
	Get(ctx context.Context, user string, now time.Time) (LockoutRecord, bool, error)
	Increment(ctx context.Context, user string, now time.Time) (LockoutRecord, error)
	Set(ctx context.Context, user string, record LockoutRecord) error
	// Lock makes a single conditional write. A zero result means the count
	// has fallen below observed. Concurrent callers get the same active end.
	Lock(ctx context.Context, user string, observed int, until, now time.Time) (time.Time, error)
	Release(ctx context.Context, user string, maxAttempts int, now time.Time) error
	Clear(ctx context.Context, user string) error
}

// LockoutStatus is a user's lockout state. JustLocked reports that this attempt
// caused the lock.
type LockoutStatus struct {
	LockoutRecord
	Locked, JustLocked bool
}

// DefaultAccountLockout locks an account after MaxAttempts failed sign-ins for
// Duration. Zero values select 10 attempts and 15 minutes.
type DefaultAccountLockout struct {
	Store       LockoutStore
	Clock       func() time.Time
	MaxAttempts int
	Duration    time.Duration
}

func (l DefaultAccountLockout) config() (DefaultAccountLockout, error) {
	if l.Store == nil || l.Clock == nil || l.MaxAttempts < 0 || l.Duration < 0 {
		return l, errors.New("invalid account lockout configuration")
	}
	if l.MaxAttempts == 0 {
		l.MaxAttempts = 10
	}
	if l.Duration == 0 {
		l.Duration = 15 * time.Minute
	}
	return l, nil
}

// Status returns the user's current lockout state without counting an attempt.
func (l DefaultAccountLockout) Status(ctx context.Context, user string) (LockoutStatus, error) {
	l, err := l.config()
	if err != nil {
		return LockoutStatus{}, err
	}
	now := l.Clock()
	r, ok, err := l.Store.Get(ctx, user, now)
	if err != nil || !ok {
		return LockoutStatus{}, err
	}
	locked := r.LockedUntil.After(now)
	if !locked {
		r.LockedUntil = time.Time{}
	}
	return LockoutStatus{LockoutRecord: r, Locked: locked}, nil
}

// ReserveAttempt counts before the password check. The threshold attempt may
// check its password. Every later reservation during the lock must be refused.
func (l DefaultAccountLockout) ReserveAttempt(ctx context.Context, user string) (LockoutStatus, error) {
	l, err := l.config()
	if err != nil {
		return LockoutStatus{}, err
	}
	now := l.Clock()
	for attempt := 0; ; attempt++ {
		r, err := l.Store.Increment(ctx, user, now)
		if err != nil {
			return LockoutStatus{}, err
		}
		if r.Failures < 1 {
			return LockoutStatus{}, errors.New("lockout store returned an invalid count")
		}
		if r.LockedUntil.After(now) {
			return LockoutStatus{LockoutRecord: r, Locked: true}, nil
		}
		if r.Failures < l.MaxAttempts {
			return LockoutStatus{LockoutRecord: r}, nil
		}
		// Other callers can release unchecked attempts between increment and
		// lock. A count that still meets the threshold needs no new increment.
		end, err := l.Store.Lock(ctx, user, l.MaxAttempts, now.Add(l.Duration), now)
		if err != nil {
			return LockoutStatus{}, err
		}
		if !end.IsZero() {
			if !end.After(now) {
				return LockoutStatus{}, errors.New("lockout store returned an expired lock")
			}
			r.LockedUntil = end
			return LockoutStatus{LockoutRecord: r, Locked: true, JustLocked: r.Failures == l.MaxAttempts}, nil
		}
		// A successful authentication may have cleared the observed count.
		// The recount's own refused lock admits the attempt unlocked.
		if attempt == 1 {
			return LockoutStatus{LockoutRecord: r}, nil
		}
	}
}

// ReleaseAttempt returns a reserved attempt whose password check passed, so it
// does not count as a failure.
func (l DefaultAccountLockout) ReleaseAttempt(ctx context.Context, user string) error {
	l, err := l.config()
	if err != nil {
		return err
	}
	return l.Store.Release(ctx, user, l.MaxAttempts, l.Clock())
}

// Reset clears the user's failures and lock.
func (l DefaultAccountLockout) Reset(ctx context.Context, user string) error {
	l, err := l.config()
	if err != nil {
		return err
	}
	return l.Store.Clear(ctx, user)
}

// CheckPassword applies the reservation to a stable, server-resolved user ID.
// Successful authentication clears the account. ErrPasswordNotChecked releases the reservation. Other verifier errors
// leave the attempt counted because the password may have been checked.
func (l DefaultAccountLockout) CheckPassword(ctx context.Context, user string, verify func(context.Context) (bool, error)) (bool, error) {
	if user == "" || verify == nil {
		return false, errors.New("missing account or credential verifier")
	}
	res, err := l.ReserveAttempt(ctx, user)
	if err != nil {
		return false, err
	}
	if res.Locked && !res.JustLocked {
		if err := l.ReleaseAttempt(ctx, user); err != nil {
			return false, err
		}
		return false, nil
	}
	ok, err := verify(ctx)
	if errors.Is(err, ErrPasswordNotChecked) {
		return false, l.ReleaseAttempt(ctx, user)
	}
	if err != nil || !ok {
		return false, err
	}
	if err := l.Reset(ctx, user); err != nil {
		return false, err
	}
	return true, nil
}

type lockoutEntry struct {
	LockoutRecord
	touched time.Time
	seq     uint64
}

// MemoryLockoutStore is a process-local LockoutStore for one instance in
// development and tests.
type MemoryLockoutStore struct {
	mu            sync.Mutex
	entries       map[string]lockoutEntry
	clock         func() time.Time
	ttl           time.Duration
	limit, writes int
	seq           uint64
}

// MemoryLockoutOptions configures NewMemoryLockoutStore. TTL and MaxEntries
// bound memory use. Zero selects 24 hours and 10000 records; the largest
// time.Duration keeps idle records and math.MaxInt never evicts by count.
type MemoryLockoutOptions struct {
	Clock      func() time.Time
	TTL        time.Duration
	MaxEntries int
}

// NewMemoryLockoutStore checks o and returns a store.
func NewMemoryLockoutStore(o MemoryLockoutOptions) (*MemoryLockoutStore, error) {
	if o.Clock == nil || o.TTL < 0 || o.MaxEntries < 0 {
		return nil, errors.New("invalid lockout store configuration")
	}
	if o.TTL == 0 {
		o.TTL = 24 * time.Hour
	}
	if o.MaxEntries == 0 {
		o.MaxEntries = 10000
	}
	return &MemoryLockoutStore{entries: make(map[string]lockoutEntry), clock: o.Clock, ttl: o.TTL, limit: o.MaxEntries}, nil
}

func (s *MemoryLockoutStore) expired(e lockoutEntry, now time.Time) bool {
	return !e.LockedUntil.After(now) && now.Sub(e.touched) >= s.ttl
}
func (s *MemoryLockoutStore) get(user string, now time.Time) (LockoutRecord, bool) {
	e, ok := s.entries[user]
	if ok && s.expired(e, now) {
		delete(s.entries, user)
		return LockoutRecord{}, false
	}
	return e.LockoutRecord, ok
}

// Get returns the user's record and whether one exists.
func (s *MemoryLockoutStore) Get(ctx context.Context, user string, now time.Time) (LockoutRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return LockoutRecord{}, false, err
	}
	r, ok := s.get(user, now)
	return r, ok, nil
}

// Increment adds a failure and returns the new record.
func (s *MemoryLockoutStore) Increment(ctx context.Context, user string, now time.Time) (LockoutRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return LockoutRecord{}, err
	}
	r, _ := s.get(user, now)
	if !r.LockedUntil.IsZero() && !r.LockedUntil.After(now) {
		r = LockoutRecord{}
	}
	if r.Failures == math.MaxInt {
		return LockoutRecord{}, errors.New("lockout count exhausted")
	}
	r.Failures++
	s.put(user, r, now)
	return r, nil
}

// Set replaces the user's record.
func (s *MemoryLockoutStore) Set(ctx context.Context, user string, r LockoutRecord) error {
	if r.Failures < 0 {
		return errors.New("invalid lockout count")
	}
	now := s.clock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	s.put(user, r, now)
	return nil
}

// Lock implements LockoutStore.
func (s *MemoryLockoutStore) Lock(ctx context.Context, user string, observed int, until, now time.Time) (time.Time, error) {
	if observed < 1 || !until.After(now) {
		return time.Time{}, errors.New("invalid conditional lock")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	r, ok := s.get(user, now)
	if !ok || r.Failures < observed {
		return time.Time{}, nil
	}
	if r.LockedUntil.After(now) {
		return r.LockedUntil, nil
	}
	e := s.entries[user]
	e.LockedUntil = until
	s.entries[user] = e
	return until, nil
}

// Release removes one reserved failure.
func (s *MemoryLockoutStore) Release(ctx context.Context, user string, maxAttempts int, now time.Time) error {
	if maxAttempts < 1 {
		return errors.New("invalid attempt threshold")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	r, ok := s.get(user, now)
	if !ok || !r.LockedUntil.IsZero() && !r.LockedUntil.After(now) {
		return nil
	}
	if r.Failures <= 1 {
		delete(s.entries, user)
		return nil
	}
	e := s.entries[user]
	e.Failures--
	if e.Failures < maxAttempts {
		e.LockedUntil = time.Time{}
	}
	s.entries[user] = e
	return nil
}

// Len reports how many records the store holds, expired ones not yet swept
// included.
func (s *MemoryLockoutStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

// Clear deletes the user's record.
func (s *MemoryLockoutStore) Clear(ctx context.Context, user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	delete(s.entries, user)
	return nil
}
func (s *MemoryLockoutStore) put(user string, r LockoutRecord, now time.Time) {
	seq := s.entries[user].seq
	if _, ok := s.entries[user]; !ok {
		s.seq++
		seq = s.seq
	}
	s.entries[user] = lockoutEntry{r, now, seq}
	s.writes++
	if s.writes < 1000 && len(s.entries) <= s.limit {
		return
	}
	s.writes = 0
	var victim string
	haveVictim := false
	for key, e := range s.entries {
		if s.expired(e, now) {
			delete(s.entries, key)
			continue
		}
		if key != user && (!haveVictim || evictLockFirst(e, s.entries[victim], now)) {
			victim = key
			haveVictim = true
		}
	}
	if haveVictim && len(s.entries) > s.limit {
		delete(s.entries, victim)
	}
}
func evictLockFirst(a, b lockoutEntry, now time.Time) bool {
	al, bl := a.LockedUntil.After(now), b.LockedUntil.After(now)
	if al != bl {
		return !al
	}
	if al && !a.LockedUntil.Equal(b.LockedUntil) {
		return a.LockedUntil.Before(b.LockedUntil)
	}
	if !al && a.Failures != b.Failures {
		return a.Failures < b.Failures
	}
	if !al && !a.touched.Equal(b.touched) {
		return a.touched.Before(b.touched)
	}
	return a.seq < b.seq
}
