// Package passkey implements WebAuthn ceremonies using application-owned
// passkey and single-use challenge stores.
package passkey

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

// Credential is a registered passkey.
type Credential struct {
	ID, UserID, RPID      string
	PublicKey             []byte
	Counter               uint32
	Transports            []string
	AAGUID, Name          string
	MultiDevice, BackedUp bool
	CreatedAt             time.Time
	LastUsedAt            *time.Time
}

// Challenge is a pending ceremony's challenge and what it is bound to.
type Challenge struct {
	Value, Kind, RPID, UserID, Session string
	ExpiresAt                          time.Time
}

// ChallengeStore keeps pending ceremonies. Take must remove the challenge
// atomically, so each is used once.
type ChallengeStore interface {
	Put(context.Context, string, Challenge) error
	Take(context.Context, string) (*Challenge, error)
}

// AddResult is the outcome of Store.Add.
type AddResult int

const (
	// Added reports a stored credential.
	Added AddResult = iota + 1
	// Duplicate reports a credential ID that already exists.
	Duplicate
	// LimitReached reports that the user already has the maximum number of
	// passkeys.
	LimitReached
)

// Use binds the counter update to the credential that verified the assertion.
type Use struct {
	UserID, RPID      string
	PublicKey         []byte
	Previous, Counter uint32
	BackedUp          bool
	At                time.Time
}

// Store keeps passkeys. Add and RecordUse must be atomic.
type Store interface {
	List(ctx context.Context, user, rp string) ([]Credential, error)
	Find(context.Context, string) (*Credential, error)
	Add(context.Context, Credential, int) (AddResult, error)
	RecordUse(context.Context, string, Use) (bool, error)
	Rename(ctx context.Context, user, id, name string) (bool, error)
	Remove(ctx context.Context, user, id string) (bool, error)
}

// MemoryStore is a process-local Store for development and tests. Credentials
// are lost on restart and lookups scan every row; use a database in production.
type MemoryStore struct {
	mu          sync.Mutex
	clock       func() time.Time
	credentials map[string]Credential
	challenges  map[string]Challenge
}

// NewMemoryStore returns an empty store.
func NewMemoryStore(clock func() time.Time) (*MemoryStore, error) {
	if clock == nil {
		return nil, errors.New("missing passkey clock")
	}
	return &MemoryStore{clock: clock, credentials: map[string]Credential{}, challenges: map[string]Challenge{}}, nil
}
func clone(c Credential) Credential {
	c.PublicKey = slices.Clone(c.PublicKey)
	c.Transports = slices.Clone(c.Transports)
	if c.LastUsedAt != nil {
		c.LastUsedAt = new(*c.LastUsedAt)
	}
	return c
}

// List returns the user's passkeys, oldest first. An empty rp includes every
// relying party.
func (s *MemoryStore) List(ctx context.Context, user, rp string) ([]Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out []Credential
	for _, c := range s.credentials {
		if c.UserID == user && (rp == "" || rp == c.RPID) {
			out = append(out, clone(c))
		}
	}
	slices.SortFunc(out, func(a, b Credential) int {
		if n := a.CreatedAt.Compare(b.CreatedAt); n != 0 {
			return n
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return out, nil
}

// Find returns the credential id, or nil.
func (s *MemoryStore) Find(ctx context.Context, id string) (*Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, ok := s.credentials[id]
	if !ok {
		return nil, nil
	}
	return new(clone(c)), nil
}

// Add stores c unless its ID exists or its user already has limit passkeys.
func (s *MemoryStore) Add(ctx context.Context, c Credential, limit int) (AddResult, error) {
	if c.ID == "" || c.UserID == "" || c.RPID == "" || len(c.PublicKey) == 0 || limit < 1 {
		return 0, errors.New("invalid passkey or limit")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if _, ok := s.credentials[c.ID]; ok {
		return Duplicate, nil
	}
	count := 0
	for _, v := range s.credentials {
		if v.UserID == c.UserID {
			count++
		}
	}
	if count >= limit {
		return LimitReached, nil
	}
	s.credentials[c.ID] = clone(c)
	return Added, nil
}

// RecordUse implements Store.
func (s *MemoryStore) RecordUse(ctx context.Context, id string, u Use) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	c, ok := s.credentials[id]
	if !ok || c.UserID != u.UserID || c.RPID != u.RPID || !bytes.Equal(c.PublicKey, u.PublicKey) || c.Counter != u.Previous || (c.Counter != 0 || u.Counter != 0) && u.Counter <= c.Counter || u.BackedUp && !c.MultiDevice {
		return false, nil
	}
	c.Counter = u.Counter
	c.LastUsedAt = new(u.At)
	c.BackedUp = u.BackedUp
	s.credentials[id] = c
	return true, nil
}
func credentialName(s string) string {
	name := []rune(strings.TrimSpace(s))
	if len(name) == 0 {
		return "Passkey"
	}
	return string(name[:min(64, len(name))])
}

// Rename implements Store.
func (s *MemoryStore) Rename(ctx context.Context, user, id, name string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	c, ok := s.credentials[id]
	if !ok || c.UserID != user {
		return false, nil
	}
	c.Name = credentialName(name)
	s.credentials[id] = c
	return true, nil
}

// Remove implements Store.
func (s *MemoryStore) Remove(ctx context.Context, user, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if c, ok := s.credentials[id]; !ok || c.UserID != user {
		return false, nil
	}
	delete(s.credentials, id)
	return true, nil
}

// memoryChallengeCap bounds pending ceremonies. Expired ones are swept only
// when the store is full, so an insert does not scan every challenge.
const memoryChallengeCap = 10000

// Put implements ChallengeStore.
func (s *MemoryStore) Put(ctx context.Context, id string, c Challenge) error {
	if id == "" || c.Value == "" {
		return errors.New("missing ceremony ID or challenge")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(s.challenges) >= memoryChallengeCap {
		now := s.clock().UnixMilli()
		for key, old := range s.challenges {
			if now >= old.ExpiresAt.UnixMilli() {
				delete(s.challenges, key)
			}
		}
		if len(s.challenges) >= memoryChallengeCap {
			return errors.New("too many pending passkey ceremonies")
		}
	}
	if _, ok := s.challenges[id]; ok {
		return errors.New("duplicate ceremony ID")
	}
	s.challenges[id] = c
	return nil
}

// Take implements ChallengeStore.
func (s *MemoryStore) Take(ctx context.Context, id string) (*Challenge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, ok := s.challenges[id]
	delete(s.challenges, id)
	if !ok || s.clock().UnixMilli() >= c.ExpiresAt.UnixMilli() {
		return nil, nil
	}
	return &c, nil
}
