package bff

import (
	"context"
	"sync"
	"time"
)

// CookieUses serializes operations on a verified cookie or pending request.
// Use calls fn at most once, while holding exclusive use of key. If fn returns
// true, the key stays spent until expires even if the caller cancels. An
// already spent or expired key returns ErrSession without calling fn. Only
// digests and deadlines need to be stored. Replicas must share one backend.
type CookieUses interface {
	Use(ctx context.Context, key [32]byte, expires time.Time, fn func() bool) error
}

type cookieUse struct {
	gate       chan struct{}
	users      int
	spentUntil time.Time
}

// MemoryCookieUses coordinates handlers in the same process.
type MemoryCookieUses struct {
	clock     func() time.Time
	mu        sync.Mutex
	rows      map[[32]byte]*cookieUse
	nextPrune time.Time
}

// NewMemoryCookieUses returns a process-local CookieUses. It panics when clock
// is nil.
func NewMemoryCookieUses(clock func() time.Time) *MemoryCookieUses {
	if clock == nil {
		panic("bff: nil cookie clock")
	}
	return &MemoryCookieUses{clock: clock, rows: make(map[[32]byte]*cookieUse)}
}

// Use runs fn while holding key and marks the cookie spent until expires when
// fn reports true.
func (m *MemoryCookieUses) Use(ctx context.Context, key [32]byte, expires time.Time, fn func() bool) error {
	m.mu.Lock()
	now := m.clock()
	if !now.Before(m.nextPrune) {
		for k, row := range m.rows {
			if row.users == 0 && !now.Before(row.spentUntil) {
				delete(m.rows, k)
			}
		}
		m.nextPrune = now.Add(time.Second)
	}
	row := m.rows[key]
	if row == nil {
		row = &cookieUse{gate: make(chan struct{}, 1)}
		m.rows[key] = row
	}
	row.users++
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		row.users--
		if row.users == 0 && row.spentUntil.IsZero() {
			delete(m.rows, key)
		}
		m.mu.Unlock()
	}()
	select {
	case row.gate <- struct{}{}:
		defer func() { <-row.gate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !m.clock().Before(expires) || !row.spentUntil.IsZero() {
		return ErrSession
	}
	// Leave the credential spent if the operation unwinds after using it.
	row.spentUntil = expires
	if !fn() {
		row.spentUntil = time.Time{}
	}
	return nil
}
