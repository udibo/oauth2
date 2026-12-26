package oauth2

import (
	"container/list"
	"context"
	"errors"
	"sync"
	"time"
)

const authRequestLifetime = 10 * time.Minute

// AuthRequestStorage persists pending authorizations. Take must return and
// delete a record atomically across all workers. Unknown keys return nil.
// Clear on a shared store prunes expired records and preserves live sign-ins.
type AuthRequestStorage interface {
	Set(context.Context, string, AuthRequestRecord) error
	Get(context.Context, string) (*AuthRequestRecord, error)
	Take(context.Context, string) (*AuthRequestRecord, error)
	Delete(context.Context, string) error
	Clear(context.Context) error
}

// DefaultMaxAuthRequests is the capacity the BFF gives its default store.
const DefaultMaxAuthRequests = 1000

// MemoryAuthRequestStorage is a bounded, process-local store with scoped Clear.
// A write at capacity drops expired records, then evicts the oldest-written
// ones, so a burst of sign-in starts can neither grow the process nor block
// new sign-ins. The cap protects memory, not sign-in: about capacity
// anonymous starts evict every real user's pending sign-in, whose callback
// then fails with an unknown state. Use it for one process, tests and local
// development. An internet-facing or multi-instance BFF uses
// bff.Options.EncryptedCookies, where each browser carries its own pending
// requests, or shared storage with its own cap, and rate-limits the login
// route (docs/known-limitations.md, "Pending sign-in limits").
type MemoryAuthRequestStorage struct {
	mu       sync.Mutex
	now      Clock
	capacity int
	rows     map[string]*list.Element
	order    *list.List
}

type memoryAuthRequest struct {
	key string
	row AuthRequestRecord
}

// NewMemoryAuthRequestStorage returns an in-memory store that holds at most
// capacity pending requests, evicting the oldest first.
func NewMemoryAuthRequestStorage(now Clock, capacity int) (*MemoryAuthRequestStorage, error) {
	if now == nil || capacity < 1 {
		return nil, errors.New("clock and positive authorization request capacity required")
	}
	return &MemoryAuthRequestStorage{now: now, capacity: capacity, rows: make(map[string]*list.Element), order: list.New()}, nil
}

// Expiry returns the recorded deadline. Older records use ten minutes after creation.
func (r AuthRequestRecord) Expiry() time.Time {
	if r.ExpiresAt != nil {
		return r.ExpiresAt.Truncate(time.Millisecond)
	}
	return r.CreatedAt.Truncate(time.Millisecond).Add(authRequestLifetime)
}

func (r AuthRequestRecord) live(now time.Time) bool {
	created := r.CreatedAt.Truncate(time.Millisecond)
	return !now.Before(created) && now.Before(r.Expiry())
}

func (r AuthRequestRecord) clone() AuthRequestRecord {
	r.CreatedAt = r.CreatedAt.Truncate(time.Millisecond)
	if r.ExpiresAt != nil {
		r.ExpiresAt = new(r.ExpiresAt.Truncate(time.Millisecond))
	}
	if r.RequireIssuer != nil {
		r.RequireIssuer = new(*r.RequireIssuer)
	}
	return r
}

func (s *MemoryAuthRequestStorage) remove(e *list.Element) {
	delete(s.rows, e.Value.(*memoryAuthRequest).key)
	s.order.Remove(e)
}

func (s *MemoryAuthRequestStorage) prune(now time.Time) {
	for e := s.order.Front(); e != nil; {
		next := e.Next()
		if !e.Value.(*memoryAuthRequest).row.live(now) {
			s.remove(e)
		}
		e = next
	}
}

// Set stores row under key, replacing any existing record.
func (s *MemoryAuthRequestStorage) Set(ctx context.Context, key string, row AuthRequestRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if key == "" {
		return errors.New("empty authorization request key")
	}
	if e, exists := s.rows[key]; exists {
		s.remove(e)
	}
	if len(s.rows) >= s.capacity {
		s.prune(s.now())
	}
	for len(s.rows) >= s.capacity {
		s.remove(s.order.Front())
	}
	s.rows[key] = s.order.PushBack(&memoryAuthRequest{key, row.clone()})
	return nil
}
func (s *MemoryAuthRequestStorage) read(ctx context.Context, key string, take bool) (*AuthRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	e, ok := s.rows[key]
	if !ok {
		return nil, nil
	}
	r := e.Value.(*memoryAuthRequest).row
	if !r.live(s.now()) {
		s.remove(e)
		return nil, nil
	}
	if take {
		s.remove(e)
	}
	result := r.clone()
	return &result, nil
}

// Get returns the unexpired record for key, or nil when there is none.
func (s *MemoryAuthRequestStorage) Get(ctx context.Context, key string) (*AuthRequestRecord, error) {
	return s.read(ctx, key, false)
}

// Take removes and returns the unexpired record for key, so only one callback
// can claim it.
func (s *MemoryAuthRequestStorage) Take(ctx context.Context, key string) (*AuthRequestRecord, error) {
	return s.read(ctx, key, true)
}

// Delete removes the record for key.
func (s *MemoryAuthRequestStorage) Delete(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if e, ok := s.rows[key]; ok {
		s.remove(e)
	}
	return nil
}

// Clear removes every record.
func (s *MemoryAuthRequestStorage) Clear(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	s.prune(s.now())
	return nil
}
