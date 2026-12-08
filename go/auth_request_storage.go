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
// Every write first drops expired records, then evicts the oldest-written
// records beyond its capacity, so an anonymous burst of sign-in starts can
// neither grow the process nor block new sign-ins. An evicted sign-in fails
// at the callback with an unknown state. Deployments with more than one
// instance, or more pending sign-ins than the capacity, need shared storage.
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

func NewMemoryAuthRequestStorage(now Clock, capacity int) (*MemoryAuthRequestStorage, error) {
	if now == nil || capacity < 1 {
		return nil, errors.New("clock and positive authorization request capacity required")
	}
	return &MemoryAuthRequestStorage{now: now, capacity: capacity, rows: make(map[string]*list.Element), order: list.New()}, nil
}

// Expiry returns the recorded deadline. Older records use ten minutes after creation.
func (r AuthRequestRecord) Expiry() time.Time {
	if r.ExpiresAt != nil {
		return time.UnixMilli(*r.ExpiresAt)
	}
	return time.UnixMilli(r.CreatedAt).Add(authRequestLifetime)
}

func (r AuthRequestRecord) live(now time.Time) bool {
	created := time.UnixMilli(r.CreatedAt)
	return !now.Before(created) && now.Before(r.Expiry())
}

func (r AuthRequestRecord) clone() AuthRequestRecord {
	r.ExpiresAt = copyPtr(r.ExpiresAt)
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
func (s *MemoryAuthRequestStorage) Get(ctx context.Context, key string) (*AuthRequestRecord, error) {
	return s.read(ctx, key, false)
}
func (s *MemoryAuthRequestStorage) Take(ctx context.Context, key string) (*AuthRequestRecord, error) {
	return s.read(ctx, key, true)
}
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
func (s *MemoryAuthRequestStorage) Clear(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	s.prune(s.now())
	return nil
}
